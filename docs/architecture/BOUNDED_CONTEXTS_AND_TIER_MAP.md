# Phase 3 Bounded Contexts, Acyclic Dependency DAG & Blast-Radius Tier 1–3 Map (`Project_Communty_App`)

- **Document Status:** `Accepted (Phase 3 Baseline + Phase 5 Slice 5.2 + ADR-0006 Kijiji Extension + ADR-0007 Community Merchant Map Extension + ADR-0008 Pure-FOSS & Self-Hosted Topology Alignment)`
- **Owner Role:** `architect` (Exclusive Write Path: `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`)
- **Last Updated:** `2027-01-01` *(`ADR-0008` pure MIT FOSS, dual self-hosted SQLite WAL [BYOR] / PostgreSQL 16+ + Observability topology, root `LICENSE` Tier-1 coverage, and honest Release 1.1 Local AI alignment; ALL §4 Tier 1/2/3 globs preserved verbatim)*
- **Policy Compliance:**
  - **Phase 5 Accepted-ADR Scope:** Authoritative structural blueprint & Blast-Radius Tier 1–3 map governing Phase 4+ code, `.agents/hooks/guard.mjs`, and `bugfix-triage` path enforcement (`0` code/manifests edited by this spec).
  - **Paired `Accepted` ADRs:** [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md), [`ADR-0006`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md), [`ADR-0007`](../adr/ADR-0007-community-merchant-map-and-osm-btcmap-integration.md), and [`ADR-0008`](../adr/ADR-0008-pure-foss-self-hosting-and-local-ai-scope.md) (all `Status: Accepted`).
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
| **`BC-02`** | **Admission & Public Directory** | 7-field non-PII `NIP-11` Directory Card, `NIP-05` resolution, `NIP-43` QR Invites (uniform `ADMISSION_INVITE_INVALID` wire error), Neighbor WoT Vouch state machine (`1` -> `probation_member`, `2` + `14d` -> `neighbor`), Probation Lobby, Zero-GPS schema guard, Self-Hosted SQLite WAL (BYOR) / Self-Hosted PostgreSQL 16+ + Observability (`ADR-0008`) `INT-08` provisioning & 1-click sovereign exit hardware/VPS migration manifest; opted-in `VerifiedMerchant` public storefront coordinates (`verified_merchant_storefronts`, 5-decimal fixed-point, strict Zero-GPS member boundary), Admin-mediated single-account OSM OAuth2 PKCE publishing, and optional 24h regional BTCMap cache (`ADR-0007`). | `AdmissionPort`, `CommunityDirectoryPort`, `OsmPublisherPort`, `BtcMapSyncPort` | `INT-01`, `INT-08`, `INT-09` | **Tier 1** *(Admission/GPS/Export/OSM OAuth2 Crypto)* / **Tier 2** *(Directory & Map Merchant Cache)* |
| **`BC-03`** | **Non-Custodial Wallet, Merchant POS & Rates** | Spark L2/Lightning sends/receives, `PENDING_VERIFICATION` reconciliation (`NEG-07`), `120s` duplicate guard, HTTPS `LNURL-pay`/`NIP-57` Zaps, Advanced On-Chain L1 Deposit/Withdraw (`> 20%` dust-exit warn, `>= 546 sats`, network prefix check), Decision A1 `merchant_owner`/`shop_manager`/`cashier_pos` delegation & instant revocation, `SatsFiatCalculator`, local `WalletContacts` anti-swap cross-check, cached fiat exchange rates (`> 60m` amber, `> 24h` sats-only, `> 5%` divergence hold), optional `NIP-44`-only `NIP-47` NWC. | `WalletPaymentPort`, `MerchantDelegationPort`, `ExchangeRatePort` *(+ `CoreProtocolEngine`)* | `INT-04`, `INT-09`, `FE-04` | **Tier 1** *(Wallet/POS/Anti-Swap/Calculator)* / **Tier 2** *(Rates/Contacts Index)* |
| **`BC-04`** | **Dual-Scope Relay Sync, Townsquare Channels & Home** | Closed Community Relay (`NIP-42` `REQ`+`EVENT` `±300s`, `NIP-29` open + role-gated channels `#general`, `#announcements`, `#discounts`, `#program-mothers`, `#merchants`, `#board-private` with **`h`-tag AND `d`-tag `kind:39000–39003` ACL + live `CLOSED` revocation** per `SEC-EXP-01`), Public International `NIP-65` pool (`3–5` relays), fail-closed `NIP-70` Scope Firewall, `NIP-04` ban, `NIP-99` `listing_type` discriminator & Decision A5 caps, Home `NIP-52` Events/Agenda & write-gated `NIP-23` `community-news`, subscribe-before-backfill, offline outbox drafts, and privacy-first Mercator BBox-bounded `/tiles/{z}/{x}/{y}.png` raster tile proxy & LRU cache (`ADR-0007`). | `RelayTransportPort`, `TileUpstreamPort` *(+ `CoreProtocolEngine`)* | `INT-05`, `INT-08`, `FE-01`, `FE-03` | **Tier 1** *(Policy/ACL/Firewall/Boot/BBox/SSRF)* / **Tier 2** *(WS Transport/Sync/Filters/Tile Cache)* |
| **`BC-05`** | **Hybrid Blossom Media & Sanitization** | Content-addressed (`SHA-256`) `BUD-01/02/03/04/09/11` across Class A (Public), Class B-1 (Auth-gated, no-mirror), and Class B-2 (Client-side E2EE, **`uploader_pubkey: null`**, no-mirror, zero-correlation `delete_token_hash = SHA256(random_256bit_token)` + `HOMEWORK_CLASS_B2_HARD_TTL_DAYS = 90`), EXIF/IPTC/XMP strip, magic-byte MIME allowlist, Classroom-only flattened static PDFs (`<= 15 MB`, **BOTH `lopdf` + `qpdf` strictly inside jailed `--network=none` `services/pdf-sanitizer-worker`**; zero in-process PDF parsing in `relay-server`), per-role & canonical `HOMEWORK_*` quotas, Orphan GC (`24h`+`7d`), offline blob integrity cache. | `MediaBlobPort` *(+ `CoreProtocolEngine` + `services/pdf-sanitizer-worker`)* | `INT-03`, `INT-06`, `FE-02` | **Tier 1** *(EXIF/MIME/Jailed PDF/E2EE/SSRF/ACL)* / **Tier 2** *(Offline Cache/GC)* |
| **`BC-06`** | **Federated Classroom LMS** | Multi-community `NIP-23`/`NIP-51` pull-mirroring from Board-allowlisted Canonical Educators, Decision A4 `"Upstream lesson updated"` provenance diff, offline audio/PDF download state, encrypted `NIP-78`/`44` progress, deterministic offline `quiz_schema_v1`, per-Classroom `NIP-29` Q&A ACLs, week-by-week `ClockPort` drip pacing (`SEC-EXP-02` / `SEC-P3-05` non-cryptographic boundary; `last_verified_relay_time_unix` strictly drip-only), private Homework E2EE multi-educator fan-out (`OQ-EXP-03` `NIP-17`/`59` + Class B-2 `delete_token_hash`) & Educator Review Queue, `NIP-58` completion certificates. | `ClassroomSyncPort` *(+ `CoreProtocolEngine`)* | `INT-05`, `FE-02` | **Tier 1** *(Allowlist/Homework E2EE/Quiz HTML Gate)* / **Tier 2** *(Mirror/Queue/Progress Sync)* |
| **`BC-07`** | **Moderation, Confidential Reporting & Safety** | Zero-Shared-Key Multi-Steward Fan-Out `NIP-56` (`kind:1984`) inside double-ephemeral `NIP-17`/`NIP-59` wraps (`SEC-P2-001`/`SEC-P2-002`), volatile `<= 24h` blind per-reporter HMAC rate bucket (`OQ-007`), Steward Desk `P0_URGENT` triage & bulk-action guard (`>= 10 / 10m`), `INT-06` async ClamAV (`1.0–1.4 GB` RAM; `>= 4 GB` Self-Hosted SQLite WAL [BYOR] opt-in, Self-Hosted PostgreSQL 16+ + Observability stack recommended) + local PDQ CSAM scanning + fail-safe `FF_INT06_STRICT_QUARANTINE`, `BUD-09` `< 15m` hide / `< 24h` purge, `SHA-256` deny-list, Immutable Backup Tombstone Ledger, `SHA-256` hash-chained audit log, Appeals. | `ModerationSafetyPort` *(+ `MediaBlobPort` scan hook)* | `INT-06` | **Tier 1 (Immutable)** |
| **`BC-08`** | **Blind Notifications & R3.3 Redacted Telemetry** | Per-community zero-content blind push wakeup listener (exact 3-field `INT-02` allowlist `{"type":"wake","wake_id","issued_at_bucket"}`, UnifiedPush/`ntfy` guarded by **Tier-1 outbound SSRF filter** in `crates/adapter-push-allowlist` + dual-flavor FCM/APNs), `30d` token TTL, `60s` burst coalescing, `0` IP logs; two-stage 16-class Pillar R3.3 PII/secret redaction pipeline (`TelemetryAndRedactionPort`) -> Self-Hosted PostgreSQL 16+ + Observability (`ADR-0008`) default `VictoriaLogs` (OTLP-swappable to `Loki`) + Self-Hosted SQLite WAL (BYOR) zero-tax `stdout`/`journald <= 100 MB` & runtime `TELEMETRY_REDACTION_HALT` circuit breaker. | `PushNotificationPort`, `TelemetryAndRedactionPort` | `INT-02`, `INT-07` | **Tier 1** *(Blind Allowlist, UnifiedPush SSRF Guard & R3.3 Redaction Gate)* / **Tier 2** *(Coalesce/Batch Sink)* |
| **`BC-09`** | **Assistant & Community Tools *(Reserved Release 1.1 — Disabled in MVP 1.0)*** | Strictly opt-in locally hosted open-weights Community AI Assistant (`Ollama` / `llama.cpp`, `AiAssistantPort`, zero cloud AI or managed AI proxies per `ADR-0008`) reading ONLY allowlisted sanitized Class A curriculum/public directory/sanitized events + redacted user prompt (`0` cohort-private or `kind:31925` RSVP egress, non-clickable plain-text output per `SEC-EXP-03`); Board-signed `https://`-only Sandboxed Tools Hub (`crates/tools-sandbox` + `lib/features/workshop`, `no-referrer`, zero user GPS, zero `NIP-07`/keystore/wallet bridge per `SEC-EXP-05`). | `AiAssistantPort` *(12th Domain Port, R1.1 Reserved)* + Tier-1 AI Privacy Firewall & `tools-sandbox` | `FE-05` | **Tier 1** *(AI Privacy Firewall & `tools-sandbox` Guard)* / **Tier 2** *(R1.1 Provider Adapter & Workshop UI)* |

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

## 3. Concrete Repository Blueprint *(Phase 4–5 + `ADR-0006` & `ADR-0007` Kijiji Extensions)*

> **Governance Guardrail:** The tree below defines the authoritative repository layout so Blast-Radius Tiers 1–3 and `.agents/hooks/guard.mjs` path globs remain exact and unambiguous across Phase 4–5, `ADR-0006`, and `ADR-0007` Kijiji milestones.

```text
Project_Communty_App/
├── LICENSE, AGENTS.md, GEMINI.md, .gitattributes # [Tier 1] Root MIT LICENSE (`ADR-0008`), Antigravity governance & LF/SRI line-ending policy (`apps/admin_web/** eol=lf`)
├── Cargo.toml, Cargo.lock, deny.toml       # [Tier 1] Workspace manifests, pinned lockfile & cargo-deny policy
├── justfile                                # [Tier 1] Portable CI & verification command entrypoint
├── scripts/                                # [Tier 1] Portable governance, FFI export-table, SRI/CSP & Spark Bitcoin-only gates
├── .agents/
│   ├── rules/**                            # [Tier 1] Immutable governance & security rules
│   ├── agents/**                           # [Tier 1] Least-privilege role definitions
│   ├── skills/**                           # [Tier 1] Canonical SOP slash skills (protected!)
│   ├── hooks/**                            # [Tier 1] Cross-platform PreToolUse/PostToolUse guard scripts (`guard.mjs`)
│   └── hooks.json                          # [Tier 1] PreToolUse/Stop guards (default-deny -> Tier 1)
├── .ci/                                    # [Tier 1] Portable OCI security, lint & test gates
│   ├── security/                           # [Tier 1] SAST, secret scan, cargo-deny, DAG lint, feature-flag check
│   └── reproducible-apk/                   # [Tier 1] Hermetic --network=none reproducible FOSS APK builder
├── crates/                                 # Shared Rust Cargo Workspace (13 active crates + tests/neg_suites; **/Cargo.toml = Tier 1)
│   ├── core-types/                         # [Tier 1 · LIVE] Canonical constants (§0.3, HOMEWORK_*, ADR-0006, ADR-0007), ErrorCode enum, schemas
│   ├── core-ports/                         # [Tier 1 · LIVE] 12 Domain Ports + sub-ports (LnurlHttpClientPort, ReceiptPrinterPort, TileUpstreamPort, OsmPublisherPort, BtcMapSyncPort) + 4 Determinism Ports
│   ├── core-protocol-engine/               # [Tier 1 · LIVE] Zero-I/O pure protocol, ACL (incl. Tourist), firewall, quiz, calc, ESC/POS, receipt zero-PII, Mercator bbox (`map_bounds.rs`), OSM XML (`osm_xml.rs`) & SSRF (`ssrf.rs`)
│   ├── core-redaction/                     # [Tier 1 · LIVE] 16-class Pillar R3.3 scrubber (incl. pqr_/pop_/adm_/pos_, ADR-0007 15 OSM/storefront keys & `/admin/osm-callback` URI) & Halt-on-Leak breaker
│   ├── core-custody/                       # [Tier 1 · LIVE] Separated key derivation, BIP-39, NIP-49, NIP-46/55, zeroize
│   ├── adapter-wallet-spark/               # [Tier 1 · LIVE] breez-sdk-spark behind WalletPaymentPort + L1 + NWC (Bitcoin-only)
│   ├── adapter-merchant-delegation/        # [Tier 1 · LIVE] Decision A1 shop_manager & cashier_pos delegation
│   ├── adapter-admission/                  # [Tier 1 · LIVE] NIP-43 / 90s physical QR invites, PoP, WoT vouching, Lobby, Zero-GPS
│   ├── adapter-moderation/                 # [Tier 1 — Planned v1.1/v1.2+ Reserved Glob] Multi-Steward fan-out, double-ephemeral NIP-59, audit chain
│   ├── adapter-relay-policy/               # [Tier 1 — Planned v1.1/v1.2+ Reserved Glob] NIP-42 ±300s, NIP-29 h+d-tag ACL, NIP-70, NIP-99/52/23 gates
│   ├── adapter-blossom-security/           # [Tier 1 · LIVE] EXIF strip, MIME pre-check, Class B-1/B-2 E2EE, delete_token_hash, SSRF, PDF worker RPC
│   ├── adapter-push-allowlist/             # [Tier 1 · LIVE] Exact 3-field INT-02 blind wakeup allowlist & UnifiedPush outbound SSRF guard
│   ├── adapter-ai-firewall/                # [Tier 1 — Planned v1.1/v1.2+ Reserved Glob] R1.1 AI Privacy Firewall & pre-egress scrubber bridge
│   ├── tools-sandbox/                      # [Tier 1 — Planned v1.1/v1.2+ Reserved] Board-signed https-only URL & zero-bridge sandbox guard (DAG-02 isolated)
│   ├── adapter-relay-sync/                 # [Tier 2 · LIVE] Dual-scope WS pools, subscribe-before-backfill, reconnect
│   ├── adapter-blossom-cache/              # [Tier 2 — Planned v1.1/v1.2+ Reserved Glob] Offline blob cache, HTTP Range resume, Orphan & 90d Hard-TTL GC
│   ├── adapter-classroom-sync/             # [Tier 2 — Planned v1.1/v1.2+ Reserved Glob] Shared Kijiji Course Library pull-mirror, local Blossom copy & Fork/Adapt
│   ├── adapter-directory-cache/            # [Tier 2 — Planned v1.1/v1.2+ Reserved Glob] NIP-11 / Directory ETag fetch & offline snapshot
│   ├── adapter-exchange-rates/             # [Tier 2 — Planned v1.1/v1.2+ Reserved Glob] Multi-source median rate cache & CB failover
│   ├── adapter-push-coalesce/              # [Tier 2 — Planned v1.1/v1.2+ Reserved Glob] 30d token TTL store & 60s burst coalescing
│   ├── adapter-local-index/                # [Tier 2 — Planned v1.1/v1.2+ Reserved Glob] Deterministic client-side SQLite search (partitioned by community_relay_url) & WalletContacts
│   ├── adapter-receipt-printer/            # [Tier 2 — Planned v1.1/v1.2+] Optional OS-paired Classic BT SPP transport behind ReceiptPrinterPort
│   ├── adapter-ai-assistant/               # [Tier 2 — Planned v1.1/v1.2+ Reserved Glob] Opt-in read-only HTTP LAN Ollama/MCP adapter (DAG-02 isolated, 0 reqwest)
│   ├── test-doubles/                       # [Tier 2 · LIVE] VirtualClock, SeededRng, InMemoryFakeRelay, DeterministicMockWalletRail, MockPushBridgeAdapter, MockMediaScanAdapter, MockReceiptPrinterAdapter, MockAiUpstreamClient, MockClassroomLibrarySource, MockTileUpstreamClient, MockOsmPublisherAdapter, MockBtcMapSyncAdapter
│   └── app-runtime/                        # [LIVE] Single 17-export C-ABI FFI facade (Mobile/Desktop/Web)
│       ├── src/lib.rs                      # [Tier 1 · LIVE] FFI entrypoint & exported security boundary
│       ├── src/ffi_cabi.rs                 # [Tier 1 · LIVE] Localized C-ABI FFI marshal (sole `unsafe` module in workspace)
│       ├── src/security/                   # [Tier 1 · LIVE] Session RAM zeroization, PIN/Backup gate bridge
│       └── src/queries/                    # [Tier 2 · LIVE] Read-only projection/query DTO handlers
├── migrations/                             # [Tier 1 · LIVE] Expand-and-contract embedded `include_str!` SQLite & PostgreSQL migrations (`0001`–`0007`)
│   ├── client_sqlite/                      # [Tier 1 · LIVE] Local device persistence schema migrations (`0001_init.sql`)
│   ├── relay_sqlite/                       # [Tier 1 · LIVE] Self-Hosted SQLite WAL (BYOR) single-node migrations (`0001`..`0007` + drill-only `.down.sql`)
│   └── relay_postgres/                     # [Tier 1 · LIVE] Self-Hosted PostgreSQL 16+ + Observability (`ADR-0008`) migrations (`0001`..`0007` + drill-only `.down.sql`)
├── services/                               # Lightweight Self-Hostable Rust Server Binaries (2 active services: relay-server & pdf-sanitizer-worker)
│   ├── relay-server/                       # [LIVE] Axum Community Relay + Embedded Blossom + Admin API + Map Tile/OSM Proxy (Self-Hosted SQLite WAL BYOR & Self-Hosted PostgreSQL 16+ parity; ZERO lopdf)
│   │   ├── src/db.rs                       # [Tier 1 · LIVE] Dual SQLite/PostgreSQL pool, dialect rewriter, `include_str!` migrations (`0001`..`0007`) & fail-closed DB TLS gate
│   │   ├── src/auth_nip98.rs               # [Tier 1 · LIVE] Extracted NIP-98 verification & 120s replay cache (shared by admin_api & ws_transport)
│   │   ├── src/admin_api/                  # [Tier 1 · LIVE] Passwordless NIP-07/46/98 `/api/v1/admin/*`, hashed RAM sessions, per-module RBAC (Profile, Townsquare, Chats, Merchants, Classroom, Avatars, Phone Signing `srq_`/`gsq_`)
│   │   ├── src/startup_preflight.rs        # [Tier 1 · LIVE] 7-point fail-closed boot gate, `FF_*` kill switches, `PCA_AI_ALLOWED_UPSTREAMS`, `PCA_MAP_BBOX` & `PCA_OSM_*`
│   │   ├── src/tombstone_ledger.rs         # [Tier 1 · LIVE] Immutable Backup Purge Tombstone Ledger
│   │   ├── src/sovereign_export.rs         # [Tier 1 · LIVE] 1-click Sovereign Exit Export (exports `verified_merchant_storefronts`, excludes `osm_oauth_credentials`) & client-signed `kind:30078` import verifier
│   │   ├── src/live_revocation.rs          # [Tier 1 · LIVE] Active WS subscription CLOSED teardown on role/subtree revoke
│   │   ├── src/map_tiles.rs                # [Tier 2 · LIVE, ADR-0007] BBox-bounded `/tiles/{z}/{x}/{y}.png` `ClockPort` LRU & `PinnedHttpsTileUpstream` single-flight tile proxy
│   │   ├── src/map_merchants.rs            # [Tier 2 · LIVE, ADR-0007] `GET /api/v1/map/merchants`, merchant storefront endpoints & live pure OSM Overpass sync (`PinnedHttpsOsmOverpassSync`)
│   │   └── src/ws_transport/               # [Tier 2 · LIVE] Axum WS loop, CGNAT-safe rate-limiter, sqlx eventstore, same-origin POS branding route & map/admin wiring
│   ├── pdf-sanitizer-worker/               # [Tier 1 · LIVE] Jailed `--network=none` `FROM scratch` pure-Rust `lopdf` static rewriter (`~0.65 MB`, 48-syscall seccomp, `noexec,nosuid` tmpfs Unix socket, `256 MB`, `30 s`, `1`-job semaphore)
│   ├── push-bridge/                        # [Tier 2 — Planned v1.1/v1.2+] Zero-content nostr-listener -> UnifiedPush / FCM / APNs (enforces Tier-1 adapter-push-allowlist)
│   ├── scan-worker/                        # [Tier 1/2 — Planned v1.1/v1.2+] Async INT-06 worker -> local ClamAV (1.0–1.4 GB RAM) + Meta PDQ HMA
│   └── rate-aggregator/                    # [Tier 2 — Planned v1.1/v1.2+] MIT Rust BTC/fiat median aggregator (external Yadio.io + CoinGecko APIs)
├── apps/
│   ├── admin_web/                          # [Tier 1 · LIVE, ALL Tier 1] Zero-extra-RAM static `/admin/` Operations Desk SPA baked into `pca-edge-caddy@sha256:` (NIP-07/46/98, volatile RAM E2EE decrypt, DOM-only previewer, SRI/CSP)
│   └── client_flutter/                     # [LIVE] Single Neutral Kijiji Flutter UI Shell (**/pubspec.yaml & pubspec.lock = Tier 1, incl. ADR-0007 `flutter_map` + `latlong2`)
│       ├── android/app/build.gradle.kts    # [Tier 1 · LIVE] Neutral `org.kijiji.community` sideload ID & FOSS flavor
│       ├── android/app/src/main/AndroidManifest.xml # [Tier 1 · LIVE] Zero-GPS strict permission allowlist (`INTERNET`, `CAMERA` [`required="false"`], `USE_BIOMETRIC`; 0 GPS/BT/storage/contacts/mic)
│       ├── android/app/src/main/res/xml/network_security_config.xml # [Tier 1 · LIVE] Cleartext traffic deny policy
│       ├── android/**/MainActivity.kt      # [Tier 1 · LIVE] `FlutterFragmentActivity` native MethodChannel & deep-link wiring
│       ├── android/**/security/            # [Tier 1 · LIVE] Keystore/StrongBox, FLAG_SECURE, BiometricAuthBridge (`BIOMETRIC_STRONG` + CryptoObject), QrScannerActivity/Bridge (CameraX+ZXing), AppDeepLinkBridge, AdminLoginDeepLinkBridge
│       ├── android/**/media/               # [Tier 1 · LIVE — Default-Deny Tier 1] Native media picker, classroom audio & safe external HTTPS link bridge
│       ├── android/**/qr/                  # [Tier 1 — Reserved Glob] Explicit Tier-1 coverage if QR scanner files are ever split out of `security/`
│       ├── ios/**                          # [Tier 1 — Planned v1.1/v1.2+] iOS bundle ID, entitlements, Secure Enclave/Keychain, Biometric, screenshot shield
│       ├── linux/**/security/              # [Tier 1] Linux libsecret / OS Keychain security glue
│       ├── macos/**/security/              # [Tier 1] macOS Keychain security glue (lowercase path)
│       ├── macos/**/Security/              # [Tier 1] macOS Keychain / Entitlements security glue (Apple casing)
│       ├── windows/**/security/            # [Tier 1] Windows Credential Manager security glue
│       ├── web/                            # [Tier 1 · LIVE] Web Companion shell (`/app/`): SHA-384 SRI + strict CSP (`img-src 'self' data:` unchanged + narrow `frame-src https://www.youtube-nocookie.com` click-to-play video per `ADR-0006 §9.2`; `/admin/` & Blossom frame-free)
│       ├── lib/core/security/              # [Tier 1 · LIVE] Backup Gate guard, Spend PIN lock, Web companion guard
│       ├── lib/application/                # [Tier 2 · LIVE] Replaceable AppRuntimeFacade, controllers, partitioned outbox, POS branding client & ADR-0007 map services
│       │   ├── map/                        # [Tier 2 · LIVE, ADR-0007] Local-only tile URL builder, bounded on-device LRU cache, `OfflineTransparentTileProvider` & map merchants client (`lib/application/{map/**,map_tile_service.dart,map_merchants_client.dart,community_models.dart}`)
│       │   └── receipt_printer/            # [Tier 2 · LIVE Seam] Optional OS-paired Classic BT SPP client adapter behind ReceiptPrinterPort
│       ├── lib/features/workshop/          # [Tier 2 — Planned v1.1/v1.2+ Placeholder] Workshop Tools Hub & non-clickable plain-text AI UI (DAG-02 isolated)
│       ├── lib/presentation/               # [Tier 3 · LIVE] Neutral Kijiji 7-tab dock, 90s QR, Tourist prompt, WCAG-AAA POS screen, Classroom badges & ADR-0007 `screens/local_merchant_map_sheet.dart` (`flutter_map` + `latlong2`, 0 GPS, 0 external redirects)
│       ├── l10n/                           # [Tier 3 · LIVE] en / fr / sw / ur (Urdu RTL) neutral Kijiji ARB translation catalogs
│       └── assets/                         # [Tier 3 · LIVE] Flutter runtime branding, illustrations & stickers bundle
├── infra/                                  # Portable OCI Compose, Start9/Umbrel, OTel + VictoriaLogs & BYOR stdout/journald <= 100 MB
│   ├── caddy/                              # [Tier 1 · LIVE] `pca-edge-caddy` Dockerfile, ACME TLS, path-scoped `/app/` (`ADR-0006 §9.2` CSP) + `/admin/` CSP/SRI, `/tiles/{z}/{x}/{y}.png` strict regex & query guard, `/admin/osm-callback` log redaction & isolated media origin (`404` on `/tiles/*`)
│   ├── pdf-sandbox/                        # [Tier 1 · LIVE] Jailed pdf-sanitizer-worker container & cgroup confinement manifests
│   ├── seccomp/                            # [Tier 1 · LIVE] 48-syscall seccomp-bpf allowlists for pdf-sanitizer-worker & hardened workers
│   ├── start9/                             # [Tier 1 — Planned v1.1/v1.2+] Official Start9 (`.s9pk`) manifest & subcontainer confinement
│   ├── umbrel/                             # [Tier 1 — Planned v1.1/v1.2+] Official Umbrel (`umbrel-app.yml` + `docker-compose.yml`) confinement
│   └── compose/                            # [Tier 2 · LIVE] Non-secret Self-Hosted SQLite WAL (BYOR) & Self-Hosted PostgreSQL 16+ + Observability (`ADR-0008`) OCI Compose & VictoriaLogs/Prometheus wiring
│       └── otel-collector.yaml             # [Tier 1 · LIVE — Evaluated BEFORE Tier-2 `infra/compose/**`] Stage-2 16-class R3.3 OTTL scrubber (incl. ADR-0007 15 OSM/storefront keys & `/admin/osm-callback` URI)
├── design/                                 # [LIVE] Canonical open-source Kijiji brand, token, icon, illustration & sticker assets
│   ├── tools/                              # [Tier 1 — Evaluated BEFORE Tier-3 `design/**`] Top-level executable brand/token build scripts (`build-tokens.ps1`, etc., matching `docs-site/scripts/**`)
│   ├── **/tools/                           # [Tier 1 — Evaluated BEFORE Tier-3 `design/**`] Nested executable asset build/export scripts (`icons/tools/export-flutter.ps1`, `build.ps1`, `marker.js`, etc., matching `docs-site/scripts/**`)
│   ├── tokens.{json,css}, logo/, ...       # [Tier 3 · LIVE] Static open-source assets (`README.md`, `tokens.json`, `tokens.css`, `logo/`, `app-icon/definitief/`, `icons/svg-lijn/`, `icons/svg-stift/`, `illustrations/`, `stickers/`)
│   └── _moodboard/                         # [.gitignore] Local non-repo inspiration, watermarks & scratch — never committed
├── docs-site/                              # [LIVE] Hermetic FOSS AI-First Documentation Portal (`https://docs.getkijiji.com`)
│   ├── scripts/                            # [Tier 1 · LIVE] Offline build, reproducible `/llms.txt` + `/llms-full.txt` generator & anti-poisoning lint
│   └── content/                            # [Tier 3 · LIVE] Non-secret public Markdown documentation source
├── tests/
│   ├── neg_suites/                         # [Tier 1 · LIVE] Canonical NEG-01..NEG-24 deterministic security test suites (incl. ADR-0007 `NEG-24A..E`)
│   └── fixtures/                           # [Tier 3 · LIVE] Seeded synthetic test fixtures (0 real PII)
└── docs/                                   # Specs, ADRs (`ADR-0001`–`ADR-0008`), Threat Model, QA Strategy, Ops Runbooks, Reviews
```

### 3.1 Live Repository Inventory vs. `Planned v1.1/v1.2+` Reserved Paths (`master`, `2026-12-27`)

| Component Group | Status on `master` | Exact Active / Reserved Paths |
|---|---|---|
| **Active Rust Workspace Crates (`13`)** | **LIVE** | `crates/{core-types,core-ports,core-redaction,core-protocol-engine,core-custody,adapter-admission,adapter-wallet-spark,adapter-merchant-delegation,adapter-push-allowlist,adapter-blossom-security,adapter-relay-sync,app-runtime,test-doubles}` (+ `tests/neg_suites`) |
| **Active Server Binaries (`2`)** | **LIVE** | `services/relay-server/` (incl. `auth_nip98.rs`, `admin_api/`, `map_tiles.rs`, `map_merchants.rs` OSM Overpass sync) & `services/pdf-sanitizer-worker/` |
| **Dual-Engine Migrations (`7`)** | **LIVE** | `migrations/relay_{sqlite,postgres}/0001..0007` + `migrations/client_sqlite/0001_init.sql` |
| **Admin SPA & Flutter Client** | **LIVE** | `apps/admin_web/` (Operations Desk `/admin/`), `apps/client_flutter/` (Android `org.kijiji.community`, Web Companion `/app/` with `ADR-0006 §9.2` CSP), `docs-site/` (`https://docs.getkijiji.com`) |
| **Deferred Appliances, Workers, iOS & AI Crates** | **`Planned v1.1/v1.2+`** | `apps/client_flutter/ios/**`, `infra/start9/**`, `infra/umbrel/**`, `services/{push-bridge,scan-worker,rate-aggregator}/**`, `crates/{adapter-ai-firewall,adapter-ai-assistant,tools-sandbox,adapter-moderation,adapter-relay-policy,adapter-blossom-cache,adapter-classroom-sync,adapter-directory-cache,adapter-exchange-rates,adapter-push-coalesce,adapter-local-index,adapter-receipt-printer}/**` *(all §4 Tier 1/2/3 glob rules remain active & fail-closed)* |

---

## 4. Canonical Blast-Radius Tier 1 / Tier 2 / Tier 3 Ownership Map (Pillars R3.4 & R3.7)

This table serves as the **authoritative source of truth** for Phase 4+ `.agents/hooks.json` `PreToolUse` path enforcement and `bugfix-triage` eligibility routing (`/bugfix-triage-prep`):

| Tier | Exact Protected Path Globs (Phase 4+ Enforcement) | Automated Agent Action | Diff Cap | Mandatory Approval Gate |
|---|---|---|---|---|
| **Tier 1: Critical / Immutable (`HITL_REQUIRED` Always — Default-Deny Fallback)** | • **Antigravity Governance, CI Gates, Scripts & Manifests/Lockfiles:** **`LICENSE`** *(root MIT license, `ADR-0008`)*, `AGENTS.md`, `GEMINI.md`, **`.gitattributes`** *(pins LF line endings for `apps/admin_web/**` & `scripts/**` preserving SHA-384 SRI)*, `.agents/rules/**`, `.agents/agents/**`, **`.agents/skills/**`**, `.agents/hooks.json`, **`.agents/hooks/**`**, `.ci/**`, `.github/workflows/**`, **`scripts/**`** *(incl. `scripts/verify_web_sri_and_csp.mjs`, `scripts/build_admin_web_sri.mjs`)*, **`docs-site/scripts/**`**, **`design/tools/**`**, **`design/**/tools/**`**, **`design/**/*.{ps1,psm1,psd1,js,mjs,cjs,sh,bash,bat,cmd,py}`** *(explicitly evaluated BEFORE Tier-3 `design/**`; `SEC-DES-01` blocks executable scripts anywhere under `design/**`)*, **`**/Cargo.toml`**, **`Cargo.lock`**, **`deny.toml`**, **`clippy.toml`**, **`**/clippy.toml`**, **`**/pubspec.yaml`** *(incl. `ADR-0007` `flutter_map` + `latlong2`)*, **`**/pubspec.lock`**, **`justfile`**<br>• **Pure Protocol, Custody & Redaction Crates:** `crates/core-types/**`, `crates/core-ports/**`, `crates/core-protocol-engine/**` *(incl. `directory_and_gps.rs`, `map_bounds.rs`, `osm_xml.rs`, `ssrf.rs`)*, `crates/core-redaction/**` *(incl. `ADR-0007` 15 OSM/storefront keys + `/admin/osm-callback` URI scrubber)*, `crates/core-custody/**`<br>• **Security, Financial, Policy, Sandbox & FFI Entrypoints:** `crates/adapter-wallet-spark/**`, `crates/adapter-merchant-delegation/**`, `crates/adapter-admission/**`, `crates/adapter-moderation/**`, `crates/adapter-relay-policy/**` *(reserved glob)*, `crates/adapter-blossom-security/**`, `crates/adapter-push-allowlist/**` *(incl. UnifiedPush outbound SSRF guard)*, `crates/adapter-ai-firewall/**` *(reserved glob)*, **`crates/tools-sandbox/**`** *(R1.1)*, **`crates/app-runtime/src/lib.rs`**, **`crates/app-runtime/src/ffi_cabi.rs`**, `crates/app-runtime/src/security/**`<br>• **Schema Migrations, Jailed PDF Worker & Fail-Closed Server Core:** `migrations/**` *(explicitly incl. **`migrations/relay_{sqlite,postgres}/0004_merchant_storefronts.sql`** & `migrations/relay_{sqlite,postgres}/000{4,5}_*` per `ADR-0007` §6.2–§6.3)*, **`services/pdf-sanitizer-worker/**`**, **`services/relay-server/src/db.rs`**, **`services/relay-server/src/auth_nip98.rs`**, **`services/relay-server/src/admin_api/**`** *(incl. `ADR-0007` OSM OAuth2 PKCE + publish)*, `services/relay-server/src/startup_preflight.rs`, `services/relay-server/src/tombstone_ledger.rs`, `services/relay-server/src/sovereign_export.rs`, `services/relay-server/src/live_revocation.rs`, `services/scan-worker/src/quarantine_gate.rs`<br>• **Native Keystore, Android/iOS Security Manifests, Desktop Security, `/admin/` & `/app/` Web Shells, `FLAG_SECURE` & Tier-1 Negative Tests:** **`apps/admin_web/**`** *(ALL Tier 1)*, **`apps/client_flutter/android/app/build.gradle.kts`**, **`apps/client_flutter/android/app/src/main/AndroidManifest.xml`** *(strict 3-permission Zero-GPS allowlist: `INTERNET`, `CAMERA` [`required="false"`], `USE_BIOMETRIC`)*, **`apps/client_flutter/android/app/src/main/res/xml/network_security_config.xml`**, **`apps/client_flutter/android/**/MainActivity.kt`**, **`apps/client_flutter/android/**/security/**`** *(incl. `KeystoreVaultBridge`, `ScreenSecurityGuard`, `BiometricAuthBridge`, `QrScannerActivity`/`QrScannerBridge`, `AppDeepLinkBridge`, `AdminLoginDeepLinkBridge`)*, **`apps/client_flutter/android/**/media/**`**, **`apps/client_flutter/android/**/qr/**`** *(reserved)*, **`apps/client_flutter/ios/**`** *(incl. `ios/**/Security/**`)*, **`apps/client_flutter/{linux,macos,windows}/**/security/**`**, **`apps/client_flutter/macos/**/Security/**`**, **`apps/client_flutter/web/**`** *(`img-src 'self' data:` unchanged)*, `apps/client_flutter/lib/core/security/**`, `tests/neg_suites/**` *(incl. `NEG-24A..E`)*<br>• **Security Infrastructure, Stage-2 OTTL & Self-Hosting Confinement:** **`infra/compose/otel-collector.yaml`** *(explicitly evaluated BEFORE Tier-2 `infra/compose/**`; incl. `ADR-0007` 15 keys + `/admin/osm-callback` URI)*, **`infra/{caddy,pdf-sandbox,seccomp}/**`** *(incl. `infra/caddy/Caddyfile` & `Caddyfile.local` `/tiles/*` + `/admin/osm-callback` rules)*, **`infra/start9/**`**, **`infra/umbrel/**`**<br>• **Accepted Security/Architecture Records:** `docs/security/**`, `docs/adr/ADR-*.md` *(once `Accepted` — incl. `ADR-0001`–`ADR-0008`)*<br>• **Default-Deny Catch-All:** **Any unmapped path not explicitly listed in Tier 2 or Tier 3 below** | **`DENY` for autonomous bug-fix agents** (`PreToolUse` hard block; read-only inspection allowed for diagnosis only) | `0` autonomous LOC | **Human-only** authorship (or explicitly Human-directed `implementer` run) + `security-auditor` + `qa-strategist` + `code-reviewer` + **Human** merge |
| **Tier 2: Core Domain & Infrastructure Adapters** | • `crates/adapter-relay-sync/**`, `crates/adapter-blossom-cache/**`, `crates/adapter-classroom-sync/**` *(reserved glob)*, `crates/adapter-directory-cache/**`, `crates/adapter-exchange-rates/**`, `crates/adapter-push-coalesce/**`, `crates/adapter-local-index/**`, **`crates/adapter-receipt-printer/**`** *(ADR-0006 optional OS-paired Classic BT SPP)*, `crates/adapter-ai-assistant/**` *(reserved glob — `DAG-02` isolated)*, `crates/test-doubles/**` *(incl. `ADR-0007` `MockTileUpstreamClient`, `MockOsmPublisherAdapter`, `MockBtcMapSyncAdapter`)*, `crates/app-runtime/src/queries/**`<br>• `services/relay-server/src/ws_transport/**` *(incl. `ADR-0007` `ws_transport/map_tiles.rs` & `ws_transport/map_merchants.rs`)*, **`services/relay-server/src/map_tiles.rs`**, **`services/relay-server/src/map_merchants.rs`** *(exact single-file `ADR-0007` Tier-2 globs ONLY — all other top-level `services/relay-server/src/*` paths default-deny to Tier 1 per `QA-P3-03`)*, `services/push-bridge/**`, `services/scan-worker/src/queue/**`, `services/rate-aggregator/**`<br>• `apps/client_flutter/lib/application/**`, **`apps/client_flutter/lib/application/map/**`** *(ADR-0007; incl. `map_tile_service.dart`, `map_merchants_client.dart`, `community_models.dart`)*, **`apps/client_flutter/lib/application/receipt_printer/**`** *(ADR-0006)*, **`apps/client_flutter/lib/features/workshop/**`** *(R1.1 Reserved — `DAG-02` isolated)*<br>• **`infra/compose/**`** *(narrow non-secret Self-Hosted SQLite WAL [BYOR] & Self-Hosted PostgreSQL 16+ + Observability [`ADR-0008`] OCI Compose wiring ONLY — `infra/compose/otel-collector.yaml` is explicitly evaluated as Tier 1 above, and all other `infra/**` paths including `infra/{caddy,pdf-sandbox,seccomp,start9,umbrel}/**` and any new `infra/<other>/**` directory default-deny to Tier 1 per `sec-phase3-gate.md §(d).1`)* | Scoped bug-fix proposal in isolated `git` worktree (`workspace: "branch"`) only after verified failing reproduction test (`R3.2`) | Max **`8` files / `300` LOC** per PR *(exceeding escalates to `architect` + Human)* | Full CI green + `qa-strategist` + `code-reviewer` + `security-auditor` + **Human** merge approval |
| **Tier 3: Isolated Leaf, UI Presentation, L10n & Docs** | • `apps/client_flutter/lib/presentation/**` *(6-state widgets, curated WCAG AA/AAA themes, formatting utilities — zero direct keystore/FFI; explicitly incl. `ADR-0007` **`apps/client_flutter/lib/presentation/screens/local_merchant_map_sheet.dart`**, `apps/client_flutter/lib/presentation/tabs/market_tab.dart`, and `apps/client_flutter/lib/presentation/screens/market_product_detail_sheet.dart`)*<br>• `apps/client_flutter/l10n/**` *(`en`/`fr`/`sw`/`ur` localization strings)*<br>• **`apps/client_flutter/assets/**`** *(Flutter runtime branding, illustrations & stickers bundle)*<br>• **`design/**`** *(static open-source brand/icon/token/illustration/sticker assets; `design/tools/**`, `design/**/tools/**` & `design/**/*.{ps1,psm1,psd1,js,mjs,cjs,sh,bash,bat,cmd,py}` remain Tier 1)*<br>• `tests/fixtures/**` *(synthetic non-PII fixtures)*<br>• **`docs-site/content/**`** *(non-secret public Markdown source for hermetic AI-first docs portal; `docs-site/scripts/**` remains Tier 1)*<br>• Non-security `docs/design/**`, `docs/qa/**` *(non-gate)*, `docs/ops/**` *(non-secret)* | Eligible for bounded automated fix PRs in Phase 5+ after R3 readiness checklist passes (`workspace: "branch"`) | Max **`5` files / `150` LOC** per PR *(retry budget max `2–3` attempts)* | Full CI green + failing-then-passing test (3x zero-flake) + `qa-strategist` (`PASS`) + `code-reviewer` (`PASS`) + policy review |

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

## 6. Independent Verification Sign-Off Ledger (`author != verifier`)

- **Phase 3 Baseline (`2026-12-10`):** Unanimous **`PASS`** across `security-auditor`, `qa-strategist`, `deploy-ops`, and `code-reviewer`; Accepted by Human Operator Ramon Korpel (`ADR-0002`–`ADR-0005`).
- **Phase 5 Slice 5.2 Tier-1 HITL Sync (`2026-12-15`):** `SEC-P5S2-SPEC-06` (`services/relay-server/src/db.rs` & `crates/app-runtime/src/ffi_cabi.rs` added to Tier 1).
- **Phase 5 `ADR-0006` Kijiji Extension Sync (`2026-12-17`):**
  - **`architect` Author Status:** **`UPDATED_TO_ACCEPTED_ADR_0006`** *(All §3 blueprint & §4 Tier 1–3 globs synchronized verbatim with Accepted `ADR-0006` §6.3, incl. `infra/compose/otel-collector.yaml` evaluated prior to Tier-2 `infra/compose/**`.)*
  - **Independent Round 2 Gate Clearance (`4fc516e`):** Unanimous **`PASS`** across [`sec-adr0006-alignment-gate.md`](../reviews/sec-adr0006-alignment-gate.md), [`qa-adr0006-alignment-gate.md`](../reviews/qa-adr0006-alignment-gate.md), [`ops-adr0006-alignment-gate.md`](../reviews/ops-adr0006-alignment-gate.md), and [`cr-adr0006-alignment-gate.md`](../reviews/cr-adr0006-alignment-gate.md).
  - **Human Operator Acceptance:** **Ramon Korpel — `APPROVED` (`2026-12-17`)** with Interim Domain Split (`rindingvijk.com` temporary Staging/fallback/docs domain; `org.kijiji.community` neutral sideload `applicationId`; Community #1 *Bitcoin Babies* hosted independently on Bitcoin Babies' own domain).
- **Phase 5 `ADR-0007` Community Merchant Map, Tile Proxy & OSM/BTCMap Sync (`2026-12-20`):**
  - **`architect` Author Status:** **`UPDATED_TO_ACCEPTED_ADR_0007`** *(Paired ADR reference, §1 `BC-02`/`BC-04` annotations, §3 repository blueprint & §4 Blast-Radius Tier 1–3 globs synchronized with Accepted [`ADR-0007`](../adr/ADR-0007-community-merchant-map-and-osm-btcmap-integration.md) §6.3 — explicitly covering Tier-1 `migrations/relay_{sqlite,postgres}/0004_merchant_storefronts.sql` / `000{4,5}_*`, narrow Tier-2 `services/relay-server/src/{map_tiles.rs,map_merchants.rs}`, `services/relay-server/src/ws_transport/{map_tiles.rs,map_merchants.rs}`, and `apps/client_flutter/lib/application/map/**`, and Tier-3 `apps/client_flutter/lib/presentation/screens/local_merchant_map_sheet.dart`, while preserving all `BC-01`–`BC-09` & `QA-P3-03` fail-closed Tier-1 default-deny rules.)*
  - **Independent Round 2 Gate Clearance (`3/3 PASS`):** Unanimous **`PASS`** across `security-auditor`, `code-reviewer`, and `qa-strategist` (`author != verifier`).
  - **Human Operator Acceptance:** **Ramon Korpel — `Accepted` (`2026-12-20`)**.
- **Phase 5 `design/` Asset & Governance Tier-Sync (`2026-12-22`):**
  - **`architect` Author Status:** **`UPDATED_FOR_DESIGN_ASSET_TIER_SYNC`** *(§3 repository blueprint & §4 Blast-Radius Tier-1/Tier-3 globs synchronized: `design/tools/**`, `design/**/tools/**` & `design/**/*.{ps1,psm1,psd1,js,mjs,cjs,sh,bash,bat,cmd,py}` (`SEC-DES-01`) -> **Tier 1** evaluated before Tier-3 `design/**`; `design/**` static open-source assets & `apps/client_flutter/assets/**` -> **Tier 3**; `design/_moodboard/` documented as `.gitignore` local scratch only; `SEC-DES-04` `icons/tools/export-flutter.ps1` path aligned.)*
  - **Human Operator HITL Approval:** **Ramon Korpel — `APPROVED` (`2026-12-22`)** *(explicit HITL authorization for `design/` Tier-1/Tier-3 governance sync; independent `author != verifier` verification routed via `coordinator`).*
- **Phase 5 Sprint G `.gitattributes` LF/SRI Tier-1 Sync (`2026-12-26`):**
  - **`architect` Author Status:** **`UPDATED_FOR_SPRINT_G_GITATTRIBUTES_TIER1`** *(Root `.gitattributes` pinning LF line endings for `apps/admin_web/**` & `scripts/**` explicitly classified as Tier 1 in §3 & §4 alongside `ADR-0006` §14 Amendment 7; all `BC-01`–`BC-09` & `QA-P3-03` default-deny rules preserved.)*
  - **Human Operator HITL Approval:** **Ramon Korpel — `APPROVED` (`2026-12-26`)** *(Sprint G Tier-1 HITL).*
- **Phase 5 Fase A Repo Inventory & `getkijiji.com` Sync (`2026-12-27`):**
  - **Scope:** Synchronized §3 repo blueprint & §3.1 inventory table to `master` (`13` active crates, `2` services, migrations `0001..0007`, LIVE `apps/admin_web/`, `auth_nip98.rs`, `admin_api/`, `map_tiles.rs`, `map_merchants.rs` pure OSM Overpass sync, `ADR-0006 §9.2` Web Companion CSP, `docs-site/` on `https://docs.getkijiji.com`, and explicit `Planned v1.1/v1.2+` labels for `ios/`, `start9/`, `umbrel/`, `push-bridge`, `scan-worker`, `rate-aggregator`, and `adapter-ai-*`). **ALL §4 Blast-Radius Tier 1/2/3 globs preserved verbatim.**
  - **Human Operator HITL Approval:** **Ramon Korpel — `APPROVED` (`2026-12-27`, Kijiji v1.0 Master Roadmap Fase A / Lane FA3).**
- **Phase 5 `ADR-0008` Pure-FOSS, Self-Hosted Persistence & Release 1.1 Local AI Alignment (`2027-01-01`):**
  - **`architect` Author Status:** **`UPDATED_TO_ACCEPTED_ADR_0008`** *(Added paired [`ADR-0008`](../adr/ADR-0008-pure-foss-self-hosting-and-local-ai-scope.md), updated prose from commercial Managed/BYOR framing to Self-Hosted SQLite WAL [BYOR] / Self-Hosted PostgreSQL 16+ + Observability, explicitly classified root MIT `LICENSE` & `ADR-0008` under Tier 1 `HITL_REQUIRED`, and preserved 100% of existing §4 Tier 1/2/3 globs for `.agents/hooks/guard.mjs` parity.)*
  - **Human Operator HITL Approval:** **Ramon Korpel — `APPROVED` (`2027-01-01`, Pure-FOSS Grant-Readiness Lane A; pending independent verifier gate sign-off).**
