# Nostr-First Backbone Architecture & `buzz.xyz` Research Brief

- **Document Status:** `Phase 1 Architectural Research & Resolved Structural Decisions`
- **Owner Role:** `architect`
- **Target Scope:** `Project_Communty_App` (Multi-Community Bitcoin Circular Economy Platform)
- **Policy Compliance:**
  - **Docs-Only:** Zero application source code, manifests, or runnable scripts.
  - **Tech-Stack-Open (Phases 0–2):** Does **not** select or lock in any programming language, frontend/mobile framework, backend runtime, database engine, or cloud vendor for `Project_Communty_App`. External systems (`block/buzz`, Spark L2, Blossom, Nostr NIPs) are analyzed strictly as **open protocol standards, factual reference baselines, and architectural patterns** to be formally scored in **Phase 3** via [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) and `docs/adr/ADR-XXXX-*.md` (all stack ADRs remain `Deferred` prior to Phase 3).
- **Primary Upstream Inputs:**
  - [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md)
  - [`docs/planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md`](../planning/LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md)
  - [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md)
  - [`docs/security/SECURITY_BASELINES.md`](../security/SECURITY_BASELINES.md)
  - [`docs/security/PHASE_1_THREAT_MODEL.md`](../security/PHASE_1_THREAT_MODEL.md) (`SEC-P1-001` through `SEC-P1-011`)
  - Primary-source inspection of [`github.com/block/buzz`](https://github.com/block/buzz) (`README.md`, `ARCHITECTURE.md`, `NOSTR.md`, `VISION_SOVEREIGN.md`, `deploy/compose/README.md`, `deploy/compose/compose.yml`, `crates/buzz-core/src/kind.rs`, `crates/buzz-relay/src/handlers/ingest.rs`, `crates/buzz-relay/src/handlers/community_provisioning.rs`, `docs/buzz-push.md`, `docs/nips/`).

---

## Executive Summary

1. **Verdict on `buzz.xyz` (`github.com/block/buzz`):** **Adopt Buzz's best architectural patterns on a lightweight circular-economy relay blueprint (Option C). Do NOT integrate Buzz directly (Option A) and do NOT fork/run unmodified `buzz-relay` (Option B).**
   - Direct code inspection of `block/buzz` (`v0.3.0`) uncovered **hard protocol and operational blockers**: `buzz-relay` enforces a **closed event-kind allowlist** (`crates/buzz-relay/src/handlers/ingest.rs`, `required_scope_for_kind`) that **rejects** standard circular-economy kinds—including **NIP-99 Marketplace/Discounts (`30402`/`30403`)**, **NIP-57 Lightning Zaps (`9734`/`9735`)**, **NIP-58 Badges (`30009`/`8`/`30008`)**, and **NIP-51 Curation Sets (`30004`)**. Furthermore, Buzz ships as a heavy 4-service engineering/AI-agent forge (PostgreSQL 17 + Redis 7 + S3/Silo + Git storage), lacks a production rate limiter (`AlwaysAllowRateLimiter` test stub only), leaves NIP-29 `kind:9009` invites as a deferred no-op, and silently strips off-domain NIP-05 handles.
   - **What IS worth adopting from Buzz:** Its **host-authoritative multi-community tenancy (`Community = Relay URL`)**, its clean split between **NIP-43 community membership** and **NIP-29 group/announce channels**, **co-located Blossom media**, **NIP-56 private moderation reporting + tamper-evident audit trails**, and its **zero-I/O protocol core** pattern (ideal for R3 deterministic testing).
2. **Nostr-First Backbone Reality Check:** Roughly **80–85% of MVP product state** (identity, profiles, community membership/roles, Townsquare feeds, NIP-17/59 E2EE DMs, Marketplace & autonomous Merchant Discount Campaigns, Federated Classroom lessons/curricula/badges, and Zap receipts) maps cleanly onto **standard Nostr NIPs + Blossom**. The remaining **15–20% cannot live purely on Nostr** and MUST be modeled as tiny, swappable, vendor-neutral service boundaries:
   - Zero-Content Blind Mobile Push Notification Bridge (Android-first + iOS; zero PII/amounts on push providers or lock screens per `SEC-P1-006`)
   - Two-Class Blossom Media Persistence, EXIF Stripping & Abuse/CSAM Takedown Gate (`INT-06`, per `SEC-P1-005`)
   - LNURL-pay / Offline Zap Bridge + Spark L2 Operator/SSP Rail (with encrypted recovery-bundle durability & dust-exit criteria scored in Phase 3 per `SEC-P1-007`) + Local Fiat Rate Cache
   - Open Signed Community Bootstrap Directory (strictly exposing pre-join **Community Directory Card: name + aggregate counts only**) & Optional Managed "Relay-in-a-Box" Control Plane — **zero GPS verification service** (GPS permanently removed as an admission/AuthZ gate per `ARCH-Q2` / `SEC-P1-002`)
3. **Zero-Code Multi-Community Scaling:** Defining **"Community = Compliant Nostr Relay URL + NIP-11 Capability Profile"** allows Community #2, #3, and #100 to onboard via either **Bring-Your-Own-Relay (BYOR)** or **Managed Relay-in-a-Box** with **zero application code changes**, replacing the legacy hardcoded `CountryCode = 'KE' | 'BI' | 'PK'` model (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:20`).
4. **Resolved Phase 1 Human Operator Architectural Decisions:**
   - **Separated Key Custody (`ARCH-Q1` RESOLVED):** Independent Wallet Root Seed vs. Nostr Identity Key inside OS hardware keystore baseline; NIP-49 encrypted Nostr backup + guided 12-word wallet backup; zero `localStorage` or cloud-UID escrow (`SEC-P1-001`).
   - **Zero-GPS Trust-Based Admission (`ARCH-Q2` RESOLVED):** GPS removed as an AuthZ/admission gate; replaced by Steward/Merchant short-TTL NIP-43 QR Invite Codes + Neighbor WoT Vouching + strict closed-relay Probation Lobby (`SEC-P1-002`).
   - **Federated Multi-Community Classroom (§2.3):** Publisher/Subscriber model (`NIP-23` + `NIP-51` + `NIP-58` + `Blossom`) with Canonical Curriculum Authority `npub`s, per-community Trusted Educator `npub` allowlists, local translations referencing upstream `a`-tags, SHA-256 media integrity, and community-scoped learner progress/badges (`SEC-P1-005`).
   - **Decoupled Merchant Identity & Receive-Only Cashier POS Seam (§2.4):** Three-actor cryptographic separation between Personal Member `npub`, Shop/Merchant `npub`, and MVP **Receive-Only Cashier POS** capability (extensible to granular delegated staff roles in Phase 2 per `SEC-P1-004`).

---

## 1. `buzz.xyz` (`github.com/block/buzz`) Deep Architectural Analysis & Honest Verdict

### 1.1 How Buzz Actually Works (Primary-Source Observations)

Block's **Buzz** (`Apache-2.0`, currently pinned at release `0.3.0` in `deploy/compose/README.md`) is an open-source, self-hostable **team workspace and AI-agent software forge** built on Nostr. Its repos split into `block/buzz` (Rust relay, CLI, ACP agent harness), `block/buzz-app` (desktop/web), `block/buzz-mobile` (Flutter iOS/Android, still marked *"Being wired up"*), and `block/buzz-plugins`.

| Architectural Dimension | Verified Implementation in `block/buzz` | Relevance to `Project_Communty_App` |
|---|---|---|
| **Workspace / Multi-Community Model** | **Host-authoritative tenancy:** The relay domain/URL selects the community (`req.community = resolve_host(connection.host)` in `ARCHITECTURE.md` §1 & `NOSTR.md`). Single-relay mode serves one implicit community; multi-community mode serves many isolated tenants via subdomains on shared infra (`POST /operator/communities` in `community_provisioning.rs`). **No custom tenant tag** is added to the Nostr wire format. | **High Value (Adopt Pattern).** Cleanest way to support both sovereign BYOR domains and multi-tenant managed relays with identical client code. |
| **Auth & Relay Access (`NIP-42`, `NIP-98`, `NIP-43`)** | Proactive **NIP-42** WebSocket challenge (`kind:22242`, ±60s replay window) + **NIP-98** HTTP auth (`kind:27235`). Community-wide membership uses **NIP-43** (`kind:13534` relay-signed roster, `9030–9032` admin commands, `28936` leave) plus optional `pubkey_allowlist`. | **High Value (Adopt Pattern).** Separating community-wide membership (NIP-43) from channel membership (NIP-29) fits our Community Board & Role model well. |
| **Channels & Roles (`NIP-29`)** | Supports `kind:9` chat, `kind:7` reactions, `kind:5` deletions, `9000–9008` admin ops, `9021/9022` join/leave, and relay-signed `39000–39002` state. Adds strong patterns: **announce channels** (`open` + `join_role=guest` = read-only for members), **`admin_adds`**, **`auto_join` default channels**, and **`unlisted`** channels. However: **`kind:9009` (Create Invite) is a deferred no-op** and **`kind:39003` (Group Roles) is not emitted** (`NOSTR.md`). | **Mixed.** Patterns (announce/default/`admin_adds`) are great; missing `9009` invites and `39003` roles are gaps for grassroots community onboarding. |
| **Event Kind Handling (`ingest.rs` & `kind.rs`)** | `crates/buzz-relay/src/handlers/ingest.rs` (`required_scope_for_kind`) uses a **strict closed allowlist** of ~127+ Buzz-registered kinds (mostly Slack/Git/AI-agent kinds `40000–49999`, NIP-34 Git, and 24 custom Buzz NIPs in `docs/nips/`). Any unlisted kind is **rejected** (`Err("restricted: unknown event kind")`). **Zero support** for NIP-99 (`30402`), NIP-57 (`9734`/`9735`), NIP-58 (`30009`/`8`), NIP-51 curation sets (`30004`), or general NIP-40 expiration. | **CRITICAL BLOCKER** for direct integration/unmodified relay use. Marketplace, Merchant Discounts, Zaps, Badges, and Classroom Curricula fail on ingest. |
| **Identity & Cross-Relay Isolation** | Intentionally **closed single-workspace silo** (no cross-relay gossip). `kind:0` profile sync **silently clears off-domain NIP-05 handles** (`NOSTR.md`). DMs use NIP-17 gift wraps (`kind:1059`) scoped strictly inside the single community domain. | **Friction / Mismatch.** Circular-economy users need portable sovereign identities and Dual-Scope Townsquare (Community + International Nostr). |
| **Media (`Blossom`)** | Co-located **BUD-01 / BUD-02** endpoints (`PUT /media/upload` with `kind:24242` auth, 50 MB limit; `GET /media/{sha256}.{ext}`) backed by S3/MinIO (Silo). | **High Value (Adopt Pattern).** Co-located community Blossom media simplifies permissions and backup portability. |
| **Moderation & Audit** | **NIP-56 (`kind:1984`)** reports write to a private `moderation_reports` queue (never fanned out publicly). Signed moderation commands (`9040–9044` ban/unban/timeout/resolve) + SHA-256 **hash-chained audit log** (`buzz-audit`). | **High Value (Adopt Pattern).** Directly satisfies [`SECURITY_BASELINES.md`](../security/SECURITY_BASELINES.md) reporter anonymity & immutable audit trail requirements. |
| **Infrastructure Footprint** | `deploy/compose/compose.yml` requires **4 stateful components + init container**: `buzz-relay` (Rust/Axum) + **`postgres:17-alpine`** (monthly range partitioning) + **`redis:7-alpine`** (pub/sub, presence, typing) + **`pgsty/silo`** (MinIO S3 fork) + **`/data/git` volume** + optional Caddy TLS + separate APNs push gateway (`Dockerfile.push-gateway`). | **Severe Overkill for Grassroots Communities.** High RAM/ops burden for a 50–5,000 member local circular economy running on a small VPS or local hardware. |
| **Maturity & Security Gaps (`v0.3.0`)** | **No production rate limiter** (`ARCHITECTURE.md` §9 #2: only `AlwaysAllowRateLimiter` test stub). Mobile push (`buzz-push-v1`) is experimental and **Apple APNs-centric** (`docs/buzz-push.md`), whereas emerging-market circular economies are overwhelmingly Android-first. Core handlers are large (`ingest.rs` ~372 KB, `auth.rs` ~246 KB, `req.rs` ~216 KB). | **High Risk** if depended on directly for live community operations today. |

---

### 1.2 Honest Comparison Matrix: Option A vs. Option B vs. Option C

| Evaluation Dimension | **Option A: Integrate Buzz Directly** (Use Buzz apps/plugins + `buzz-relay`) | **Option B: Fork / Run `buzz-relay` Only** (Custom client + forked Buzz relay) | **Option C: Adopt Buzz Patterns on a Lightweight Circular-Economy Relay Blueprint** *(Recommended)* |
|---|---|---|---|
| **MVP Feature Fit** (Wallet, Zaps, Marketplace, Discounts, Classroom, Dual Townsquare) | **Poor (Blocker).** Buzz is a Slack+Git+AI-agent workspace; zero Bitcoin wallet, Marketplace, Classroom, or International Townsquare. | **Poor without heavy Rust surgery.** Must patch `ingest.rs` (~372 KB), `kind.rs`, `req.rs`, `buzz-db`, and `buzz-search` allowlists to admit NIP-99/57/58/51/40, fix NIP-05 stripping, and build rate limiting + Android push. | **Excellent.** Purpose-built around standard circular-economy NIPs (`01, 09, 10/22, 11, 17, 23, 25, 29, 40, 42, 43, 44, 49, 50, 51, 56, 57, 58, 59, 65, 70, 78, 86, 92, 98, 99` + Blossom). |
| **Grassroots Ops & Cost** (BYOR for Kenya / Burundi / Pakistan communities) | **Heavy.** Postgres 17 + Redis 7 + S3/Silo + Git volume + Push Gateway per community. | **Heavy.** Same 4-container operational footprint plus maintaining a private fork of a fast-moving Block monorepo. | **Lightweight.** Single lightweight relay process + embedded or simple relational store + pluggable Blossom blob storage; runs on a $5–$10/mo VPS or scales multi-tenant for Managed Relay-in-a-Box. |
| **Decentralization & Client Interop** | **Low.** Heavy reliance on 24 custom Buzz NIPs (`40000+` kinds, Buzz REST BFF routes). | **Medium-Low.** Inherits Buzz's custom NIP surface and upgrade merge conflicts whenever upstream changes schema/migrations. | **High.** Strictly standard Nostr NIPs on the wire; any community can run an independent compliant relay and swap implementations without lock-in. |
| **Security & Abuse Readiness** | **Risky (`v0.3.0`).** No enforced rate limiting today; APNs-only experimental push. | **High Fork Tax.** Must independently implement rate limiting, zero-content Android push, Steward QR/WoT admission, and track upstream security patches across 15+ Rust crates. | **Controlled.** Security invariants (`SECURITY_BASELINES.md` & `PHASE_1_THREAT_MODEL.md`: NIP-42 on `REQ`+`EVENT`, rate limiting, NIP-17/59-only E2EE, NIP-56 private reports, fail-closed AuthZ, audit chain) designed in from Day 1 with small auditable surface. |
| **Effort & Time-to-MVP** | **Deceptively Low Start -> Wall.** Saves chat UI briefly, then hits a wall on Wallet/Marketplace/Classroom/Discounts. | **High.** Learning and forking a ~60+ migration enterprise Rust/Postgres/Redis workspace costs more effort than building/configuring a slim circular-economy relay. | **Optimal.** Zero dead weight (no Git hosting, no ACP AI agent harness, no YAML workflow engine); 100% effort goes into circular-economy value. |
| **R3 Automated Bug-Fixing Fit** | **Low.** External dependency sprawl; untestable coupled infra. | **Low.** Forking a massive external Rust monorepo bloats blast radius and CI complexity. | **Excellent.** Clean zero-I/O protocol core + thin mockable adapters directly satisfy R3.2 & R3.4. |

### 1.3 Final Architectural Verdict on Buzz

> **Recommendation: Choose Option C — Adopt Buzz's Best Architectural Patterns, Not Buzz's Codebase.**
>
> Integrating or forking `block/buzz` would trade a clean circular-economy problem for a **heavy developer-tool and enterprise-infrastructure mismatch**: maintaining PostgreSQL partitioning, Redis pub/sub, S3/Silo, Git hosting hooks, and 24 AI-agent NIPs just to fight a closed kind allowlist that rejects Zaps, Marketplace listings, and Badges.
>
> Instead, **`Project_Communty_App` should steal six battle-tested design patterns from Buzz** (all protocol-level and stack-open):
> 1. **Host-authoritative community resolution** (`Community = Relay URL`, no custom tenant tag on the wire).
> 2. **Two-tier membership/governance** (NIP-43 community roster + NIP-29 channels/announce boards/default `auto_join` rooms).
> 3. **Co-located Blossom media** (`BUD-01`/`BUD-02`) behind the community's own domain and membership gate.
> 4. **NIP-56 private reporting (`kind:1984`) + signed moderation commands + hash-chained audit trail.**
> 5. **Zero-I/O core protocol library** separating signature verification, filter matching, and policy rules from storage/transport (directly enabling R3 deterministic testing).
> 6. **Subscription-before-backfill client sync invariant** (open live `REQ` overlapping historical backfill; release sync fences immediately on terminal `CLOSED`).

*(Note: In Phase 3, `deploy-ops` and `architect` may still formally include a stripped lightweight relay implementation vs. existing modular community relay archetypes—such as Khatru/Relay29/Pyramid-style composable relays—as scored candidates in `PHASE_3_STACK_EVALUATION_MATRIX.md` without committing to any language today.)*

---

## 2. Nostr-First Backbone Capability Matrix ("Nostr Protocol vs. Minimal Non-Nostr Infrastructure")

### 2.1 End-to-End MVP Module Mapping

| MVP Module | Native Nostr Protocol & NIPs (Portable, Signed, Decentralized) | What **CANNOT** Live Purely on Nostr (Honest Infrastructure Reality) | Minimization & Decentralization Strategy |
|---|---|---|---|
| **1. Nostr Account & 1-Step Onboarding** | - **NIP-01 (`kind:0`)**: Scope-separated profile metadata (`name`, `about`, `picture`, `lud16`, `nip05`)—local community attributes never auto-broadcast to public relays (`SEC-P1-003`).<br>- **NIP-19**: Canonical `npub` / `nsec` / `naddr` / `nevent` encoding.<br>- **NIP-49 (`ncryptsec`)**: Passphrase-encrypted Nostr key backup/export.<br>- **NIP-07 / NIP-46 / NIP-55**: External/remote/Android signer interop for existing Nostr users.<br>- **NIP-65 (`kind:10002`)**: Portable public outbox relay list (never includes private community relay URLs).<br>- **Decoupled Identities (§2.4):** Personal Member `npub`, Shop/Merchant `npub`, and Receive-Only Cashier POS are strictly separated (`LEGACY_AUDIT:81`, `SEC-P1-004`). | - **Device OS Hardware Keystore / Secure Enclave Custody:** Raw key storage lives strictly on the user's device OS (**zero** `localStorage`/`sessionStorage`, **zero** cloud DB/UID-derived escrow per `SEC-P1-001`).<br>- **NIP-05 Handle Resolution (`/.well-known/nostr.json`):** Standard HTTPS serving at the community's domain.<br>- **Guided Backup & Shared-Phone Controls:** Interactive 12-word wallet backup checkpoint (Progressive Custody Gating), Spend PIN/Biometric lock, and Hide-Balance mode (`SEC-P1-001`). | - **`ARCH-Q1` RESOLVED (§2.2):** Keep **Wallet Root Seed** and **Nostr Identity Key** cryptographically separated inside the OS hardware keystore baseline.<br>- Serve `/.well-known/nostr.json` directly from the community relay's HTTP surface (zero extra server).<br>- **Preserve external NIP-05 handles** (unlike Buzz, never overwrite a user's portable off-domain NIP-05). |
| **2. Non-Custodial Bitcoin Wallet (Spark L2 + Zaps + In-Store POS)** | - **NIP-57 Lightning Zaps:** `kind:9734` (signed Zap Request sent via HTTPS-only LNURL callback), `kind:9735` (signed Zap Receipt published to Community Relay and/or Public Relays).<br>- **NIP-01 (`kind:0` `lud16`) & Merchant Metadata:** Cryptographically binds user/shop Lightning Address or Spark receive descriptor to the verified `npub` (`SEC-P1-004`).<br>- **Optional NIP-47 (NWC):** Allows power users to connect an external self-custodial Lightning wallet.<br>- **Payment Payloads:** Standard **BOLT11** invoices, HTTPS-only **LNURL-pay / LNURL-withdraw**, and **BIP-21 / Unified QR** for physical in-store POS checkout. | - **Bitcoin / Spark L2 State, Recovery Bundles & Settlement:** Nostr does not move sats. Spark L2 relies on **Spark Operators (SOs)** (1-of-n honest operator model + unilateral L1 Bitcoin exit) + **Spark Service Providers (SSPs)** for Lightning bridging. Unilateral exit requires durable, seed-encrypted **recovery-bundle** persistence and accounting for **Bitcoin L1 dust-limit exit thresholds** (`SEC-P1-007`).<br>- **HTTPS LNURL-pay Callback & Offline Zap Reception:** Receiving a NIP-57 Zap or Receive-Only POS checkout while the owner app is asleep requires an HTTPS LNURL-pay / SSP receive bridge.<br>- **Local Fiat Rate Conversion (`KSH`, `BIF`, `PKR`, `USD`, `EUR`, `ZAR`):** External market-price feed/cache. | - Abstract all wallet operations behind **`WalletPaymentPort`** so Spark L2 (primary candidate) is formally evaluated in Phase 3 against recovery-bundle durability, L1 dust-exit thresholds/leaf consolidation, and operator diversity (`SEC-P1-007`).<br>- Enforce anti-swap checkout confirmation (verified Merchant Badge + sats & local fiat) and **Receive-Only Cashier POS** isolation (§2.4, `SEC-P1-004`).<br>- Cache fiat exchange rates locally on device so POS works smoothly on flaky networks. |
| **3. Marketplace & Autonomous Merchant Discount Campaigns** | - **NIP-99 Classified Listings (`kind:30402` active, `kind:30403` draft/inactive):** Structured tags (`d`, `title`, `summary`, `price` + currency, coarse shop-level `location` only—never personal GPS/fine geohashes, `t` category tags such as `marketplace` or `discount`, `imeta` Blossom media).<br>- **NIP-40 Expiration (`["expiration", "<unix_ts>"]`):** Native auto-expiry for time-bound merchant discount campaigns.<br>- **Decoupled Autonomous Publishing (§2.4):** Verified local merchants sign/publish/edit/expire discounts from their dedicated **Shop/Merchant `npub`** straight to the Community Relay—**zero central org approval bottleneck**.<br>- **Trust Verification (`SEC-P1-004`):** Relay write-policy rejects Discount kinds unless signing `pubkey` holds active `verified_merchant` role (NIP-43) / **NIP-58 (`kind:8`) Verified Merchant Badge**, with per-merchant anti-spam rate quotas and strict UGC hygiene (zero raw HTML/SVG/phishing links). | - **Atomic Single-Use Coupon Caps / Hard Inventory Counters:** Nostr is eventually consistent and cannot guarantee "strictly first 10 redemptions only" across offline devices without a stateful counter.<br>- **Rich Geospatial Map Tiles & External BTCmap Sync:** Map rendering uses tile servers/offline vector tiles; optional BTCmap location metadata sync is an outbound read/link. | - **MVP Scope Simplification:** Make MVP Merchant Discount Campaigns **time-bounded (NIP-40) and/or merchant-verified at physical POS** ("Show/scan community discount at checkout & pay with Bitcoin"), eliminating 100% of centralized coupon databases.<br>- Bind HTTPS-only payment targets inside signed Shop `npub` events and pair with **Receive-Only Cashier POS** (§2.4) so counter staff accept payments without treasury spend keys.<br>- Client-side filtering over the community relay's `kind:30402` catalog removes any centralized search backend. |
| **4. Federated Classroom (Lessons + Audio, Replacing Notion)** | - **NIP-23 Long-Form Content (`kind:30023` published, `kind:30024` draft):** Addressable/editable Markdown lessons (`d` slug, `title`, `summary`, `image`, `l` language tag `en`/`fr`/`sw`/`ur`, SHA-256 `imeta` audio/image pointers).<br>- **NIP-51 Curation Sets (`kind:30004`):** Ordered course syllabi referencing canonical and/or local translated lesson `a`-tags (`["a", "30023:<educator-pubkey>:<slug>"]`).<br>- **Publisher / Subscriber Federation (§2.3):** Canonical Curriculum Authority `npub` publishes upstream courses; each Community Board maintains a **Trusted Educator `npub` Allowlist** to mirror canonical lessons and authorize local translations/custom lessons (`SEC-P1-005`).<br>- **NIP-78 (`kind:30078`) + NIP-44 Self-Encryption:** Private cross-device learner progress sync encrypted strictly to the learner's key (tagged `["-"]` NIP-70).<br>- **NIP-58 Badges (`kind:30009`, `kind:8`, `kind:30008`):** Community-scoped graduation badges (`["-"]` protected on Community Relay) preventing global beneficiary harvesting. | - **Two-Class Blossom Media Hosting (BUD-01/02/04/09/11):** Nostr relays store JSON events, not multi-MB audio lessons. Requires content-addressed (`SHA-256`) Blossom storage with low-bitrate audio (Opus/MP3) for 2G/3G networks, mandatory EXIF stripping, MIME allowlists (zero SVG/HTML/JS), and Phase 2 `INT-06` abuse/CSAM takedown scanning (`SEC-P1-005`).<br>- **Tamper-Proof Learn-to-Earn Quiz Payouts (Deferred/Post-MVP):** Self-paced quizzes work offline/client-side; automatic sat payouts per quiz require later attestation. | - Co-locate Blossom media with each Community Relay so relays can mirror/cache subscribed canonical audio blobs (via **BUD-03 `kind:10063` / BUD-04**) for resilient offline-first field study.<br>- Client verifies Educator Schnorr signatures against the community's pinned **Trusted Educator Allowlist** AND verifies immutable Blossom **SHA-256** hashes on every fetched asset (`SEC-P1-005`).<br>- 100% replaces Notion with zero third-party CMS lock-in. |
| **5. Townsquare (Dual-Scope Nostr Client: Community vs. International)** | - **Community Scope (Community Relay):** NIP-29 channels (`kind:9`, `h` tags), community notes (`kind:1`), reactions (`kind:7`), NIP-10/NIP-22 threaded replies, NIP-99 merchant promos, NIP-57 zaps (`kind:9735`), **NIP-17 / NIP-59 Gift-Wrapped E2EE DMs (`kind:1059`)** *(legacy **NIP-04 strictly forbidden** per `SEC-P1-008`)*, NIP-09 self-deletions (`kind:5`).<br>- **International Scope (Public Relays):** User's **NIP-02 (`kind:3`)** public follow list + **NIP-65 (`kind:10002`)** outbox relays (strictly decoupled from local community roster/metadata per `SEC-P1-003`).<br>- **NIP-70 Protected Event Tag (`["-"]`):** Attached to all `LOCAL_COMMUNITY` events so compliant relays never rebroadcast them publicly. | - **Zero-Content Blind Push Notification Bridge (`SEC-P1-006`):** Mobile OSes suspend background WebSockets. A minimal per-community push bridge (evolving `nostr-listener`, `LEGACY_AUDIT:43,83`) delivers **blind wakeup signals only** via Android (FCM / UnifiedPush) & iOS (APNs) with zero message text, zero sat amounts, zero sender/community names, ephemeral token TTL, opt-out toggle, and zero IP logging.<br>- **Private Community Media Protection (`SEC-P1-005`):** Two Blossom media classes — private Townsquare/DM photos MUST be client-side E2EE before Blossom upload OR auth-gated on community Blossom with auto-mirroring disabled + client & server EXIF stripping. | - Enforce a **hard fail-closed Dual-Scope Routing Firewall** (`CommunityRelayPool` vs. `PublicRelayPool`), unmistakable public-mode UI friction, and a strict ban on 1-click private-to-public cross-posting (`SEC-P1-003`).<br>- Cap active public outbox connections (e.g., 3–5 relays) with aggressive local caching and Verified Local vs. Unverified International UI badges (`SEC-P1-010`). |
| **6. Community Board, Governance & Role System** | - **NIP-42 Mandatory Auth on `REQ` AND `EVENT` (`SEC-P1-003`, `SEC-P1-008`):** Deny-by-default authentication + membership verification on **both reads and writes**, with single-use high-entropy challenge, exact relay-URL match, tight freshness window, and never storing `kind:22242`.<br>- **NIP-43 Relay Membership & Roles:** `kind:33534` (roles), `kind:13534` (relay-signed roster), `kind:8000`/`8001` (add/remove logs), `kind:28934` (Steward/Merchant QR invite claim redemption), `kind:28936` (leave).<br>- **NIP-29 Group Channels:** `39000–39003` state, `9000–9022` actions (read-only `#announcements`, private Board governance rooms, default `auto_join` rooms).<br>- **NIP-86 Relay Management API (over NIP-98):** Admin ops (ban/unban, Trusted Educator allowlist, Verified Merchant role/badge issuance & revocation, short-TTL invite mint/revoke).<br>- **NIP-56 / NIP-17 Private Reporting (`kind:1984` wrapped via NIP-17/59):** Reporter-anonymous abuse reports routed strictly to private Board/Moderator queue. | - **Open Signed Community Bootstrap Directory:** Brand-new users discover communities via a signed **Community Directory Card** exposing **only community name + aggregate counts** (zero member lists, posts, or beneficiary PII per `ARCH-Q2`).<br>- **Tamper-Evident Audit Log & DoS/Abuse Rate Limiting:** Fail-closed relay startup checks, multi-steward signed moderation audit chain, per-IP/per-pubkey connection & write limits, and progressive Probation Lobby isolation (`SEC-P1-008`).<br>- **Zero GPS Infrastructure (`ARCH-Q2` RESOLVED):** GPS is **permanently removed** as an AuthZ/admission gate—no geofence verifier backend exists (`SEC-P1-002`). | - **Zero-GPS Trust-Based Admission (§3.3):** Admit members strictly via **Steward/Merchant short-TTL NIP-43 QR Invite Codes** + rate-limited **Neighbor WoT Vouching** + unprivileged **Probation Lobby** fallback.<br>- Always support manual `wss://` relay entry and direct QR scan so no directory can censor a community, and document clean relay export/migration portability (`SEC-P1-008`). |

---

### 2.2 Resolved Phase 1 Key Custody Decision (`ARCH-Q1` RESOLVED): Separated Wallet Root Seed vs. Nostr Identity Key

To resolve `ARCH-Q1` and satisfy `SEC-P1-001` and `SEC-P1-007` without sacrificing a seamless **1-step onboarding UX**, Phase 1 locks in **Separated Key Material inside One OS Hardware-Backed Keystore** as the mandatory baseline architecture:

- **Locked Architectural Decision (Pattern 1 Adopted; Single-Seed NIP-06 Rejected):**
  1. **Cryptographically Independent Key Material:** On tap #1, the client generates two completely independent secrets inside the device's **OS Hardware Keystore / Secure Enclave** (heavily weighted baseline for Phase 3 Stack Evaluation):
     - **Bitcoin Wallet Root Seed (BIP-39):** Strictly isolated inside `WalletPaymentPort` custody; social/Nostr signing code paths (`Townsquare`, `NIP-42`, `Blossom`, `Classroom`) have **zero API or memory access** to wallet seed entropy. Protected by a **guided 12-word wallet backup** in local languages (`en`, `fr`, `sw`, `ur`), enforced via a mandatory **Progressive Backup Checkpoint** before receiving/holding above a low community micro-balance threshold or activating merchant payouts (`SEC-P1-001`).
     - **Nostr Identity Keypair (`nsec` / `npub`):** Independent keypair isolated behind `SignerAndKeyCustodyPort`, backed up/exported strictly via **NIP-49 (`ncryptsec`) passphrase-encrypted export** (or delegated via NIP-46/NIP-55 external signers). Exporting or reusing a Nostr identity in a third-party Nostr client carries **zero risk of exposing Bitcoin funds**.
  2. **Why Single-Seed BIP-39 + NIP-06 Was Rejected:** Even with hardened BIP-32 paths, single-seed coupling creates catastrophic dual-compromise phishing risk (pasting the 12-word phrase into any third-party Nostr client drains family savings AND permanently hijacks social/merchant identity per `SEC-P1-001`) and violates personal-vs-shop separation (`§2.4`).
  3. **Shared-Device & Physical-Safety Safeguards (`SEC-P1-001`):** Separate **App/Wallet Spend PIN or Biometric Lock** with short inactivity auto-lock (independent of device unlock), **One-Tap Hide-Balance Privacy Mode**, OS screenshot/recording prevention flags (`FLAG_SECURE` equivalent) on backup screens, and clipboard-copy avoidance/auto-clear warnings.
  4. **Zero-Exception Storage Invariants:** Browser `localStorage`/`sessionStorage` key storage and cloud/DB UID-derived key escrow are **strictly forbidden** (eliminating legacy `CRITICAL` findings in `LEGACY_AUDIT:53-56`). Raw `nsec`, mnemonics, and Spark key shares MUST never enter UI state stores, logs, or R3 telemetry (`SEC-P1-009`).
  5. **Spark L2 Non-Custodial Resilience Criteria (`SEC-P1-007` — Phase 3 Scoring Gate):** Any candidate Spark L2 wallet implementation evaluated in Phase 3 MUST explicitly address: (a) durable, seed-derived AEAD **encrypted recovery-bundle** persistence/sync so unilateral L1 exit trees survive device loss/eviction, (b) **Bitcoin L1 dust-limit unilateral exit thresholds** and automated/guided leaf consolidation for emerging-market micro-balances ($2–$50 equivalent), (c) Spark Operator diversity & open-source auditability, and (d) honest user risk disclosures.

---

### 2.3 Federated Multi-Community Classroom Architecture (`NIP-23` + `NIP-51` + `NIP-58` + `Blossom`)

Replacing Notion with Nostr long-form lessons (`NIP-23`) across **multiple independent circular-economy communities** teaching overlapping curricula requires explicit cryptographic governance answering four questions: **who publishes (`npub`), how edits propagate, how local translations/custom lessons work, and how spoofing/phishing is prevented (`SEC-P1-005`)**.

`Project_Communty_App` adopts a **Publisher / Subscriber Federated Classroom Model**:

```mermaid
flowchart LR
    subgraph Upstream["Canonical Curriculum Authority (e.g., Bitcoin Babies)"]
        AuthKey["Canonical Publisher npub"]
        CanonEvents["NIP-23 Lessons (kind:30023) + NIP-51 Syllabus (kind:30004)"]
        CanonMedia["Public Blossom Media (Immutable SHA-256 Audio & Diagrams)"]
        AuthKey --> CanonEvents --> CanonMedia
    end

    subgraph CommA["Community A Relay (e.g., Kenya — Swahili)"]
        AllowA["Board Trusted Educator Allowlist (Canonical npub + Local Educator npubs)"]
        MirrorA["Pull Mirror + Local Blossom Cache"]
        LocalA["Local Educator npub: Swahili Translation (a-tag -> Canonical) + Custom Lessons"]
        ScopedA["Scoped Learner State: NIP-78/44 Self-Encrypted Progress + NIP-58 Badges (NIP-70)"]
        AllowA --> MirrorA
        AllowA --> LocalA
    end

    subgraph CommB["Community B Relay (e.g., Burundi — French)"]
        AllowB["Board Trusted Educator Allowlist (Canonical npub + Local Educator npubs)"]
        MirrorB["Pull Mirror + Local Blossom Cache"]
        LocalB["Local Educator npub: French Translation (a-tag -> Canonical) + Local Syllabus"]
        AllowB --> MirrorB
        AllowB --> LocalB
    end

    subgraph ClientCheck["Learner Client (Zero-I/O Verification)"]
        VerifySig["1. Verify Schnorr Sig vs. Pinned Community Educator Allowlist"]
        VerifyHash["2. Verify Blossom SHA-256 Hash vs. Signed imeta Tag"]
        Render["3. Safe Markdown Render (Zero Raw HTML/JS/SVG) + Offline Cache"]
        VerifySig --> VerifyHash --> Render
    end

    CanonEvents -->|"Allowlisted Pull Sync (Auto-Replaces by kind+pubkey+d)"| MirrorA
    CanonEvents -->|"Allowlisted Pull Sync (Independent Subscription)"| MirrorB
    CanonMedia -.->|"Optional BUD-04 Blob Mirror"| MirrorA
    CanonMedia -.->|"Optional BUD-04 Blob Mirror"| MirrorB
    MirrorA --> VerifySig
    LocalA --> VerifySig
    ScopedA <-->|"Private NIP-42 Session"| Render
```

1. **Who Publishes (`npub` Separation of Authority):**
   - **Canonical Publisher `npub` (Curriculum Authority):** A foundation or shared curriculum steward (e.g., Bitcoin Babies Education) maintains a dedicated publishing `npub` (isolated from personal and treasury keys). It publishes addressable/editable lessons as **NIP-23 (`kind:30023` published, `kind:30024` draft)** keyed by `(30023, <canonical-pubkey>, <d-slug>)`, ordered course syllabi as **NIP-51 Curation Sets (`kind:30004`)** referencing lesson `a`-tags, and immutable low-bitrate audio/diagram assets on Blossom referenced exclusively by **SHA-256 content hashes** in signed `imeta` tags (classified as *Public / Open Classroom Assets* under `SEC-P1-005`).
   - **Local Community Educator `npub`s:** Each Community Board appoints local educators (`educator` role in NIP-43 `kind:13534`). Local educators publish community-specific lessons, localized audio/text translations, and locally tailored `kind:30004` syllabi signed by their own `npub`—without ever needing shared credentials from the Canonical Publisher.
2. **How Updates Propagate Across Independent Communities:**
   - **Per-Community Trusted Educator `npub` Allowlist:** Each Community Board explicitly pins its **Trusted Educator `npub` Allowlist** on its own Community Relay (via NIP-86 / relay-signed governance metadata), listing subscribed Canonical Publisher `npub`(s) alongside its local Community Educator `npub`s.
   - **Pull-Only Relay Mirroring & Replaceable-Event Propagation:** Each Community Relay periodically pulls (or mirrors on educator trigger) `kind:30023` and `kind:30004` events authored by its allowlisted Canonical Publisher `npub`s—and optionally caches referenced SHA-256 Blossom blobs locally (BUD-04) so members on 2G/3G networks enjoy fast local/offline playback. Because `kind:30023` and `kind:30004` are **NIP-01 addressable (parameterized replaceable) events**, whenever the Canonical Publisher edits a lesson, fixes a typo, or updates an audio recording (updating the `SHA-256` inside the newly signed `30023` event with a newer `created_at`), subscribing Community Relays cleanly replace the prior version for that `(kind, pubkey, d)` coordinate and propagate the update to learners automatically.
   - **Community Sovereignty (Optional Version Pinning / Unsubscribe):** Communities remain 100% sovereign—a Community Board may optionally freeze/approve specific upstream event IDs before exposing edits, or remove an upstream publisher from its allowlist at any time.
3. **How Local Translations & Custom Community Lessons Work:**
   - **Localized Translations (`en`/`fr`/`sw`/`ur` + Dialects):** A Local Community Educator publishes a translated `kind:30023` lesson signed by their own allowlisted `npub` with a local `d`-slug, ISO language tag (`["l", "sw", "ISO-639-1"]`), locally recorded Blossom audio (`imeta` SHA-256), and an explicit upstream provenance `a`-tag (`["a", "30023:<canonical-pubkey>:<lesson-slug>"]`, plus optional `e`-tag referencing the translated canonical event ID). Clients automatically pair translations with the canonical lesson and alert local educators when an upstream canonical event has been updated since translation.
   - **Composed Local Syllabi:** A Community Educator's local `kind:30004` syllabus can freely combine canonical upstream `a`-tags (`30023:<canonical-pubkey>:...`) with local translated or community-only `a`-tags (`30023:<local-educator-pubkey>:...`, optionally tagged `["-"]` NIP-70 when private to that community).
4. **How Spoofing, Poisoned Medical Advice & Seed-Phishing Lessons Are Prevented (`SEC-P1-005`):**
   - **Relay Write-Policy Gate:** Community Relays reject any `kind:30023`/`30024`/`30004` Classroom event whose signing `pubkey` is absent from the community's Board-managed **Trusted Educator `npub` Allowlist**. Arbitrary community members or external actors can never inject lessons into the Classroom stream.
   - **Client-Side Cryptographic & Content-Hash Verification:** Inside the zero-I/O `CoreProtocolEngine`, every client independently verifies: (a) valid Schnorr signature on every `30023`/`30004` event, (b) author `pubkey` membership in the community's pinned Trusted Educator Allowlist (labeling *"Curriculum Authority"* vs. *"Local Educator"* transparently), (c) **exact SHA-256 hash match** on every downloaded or cached Blossom audio/image blob against the signed `imeta` tag (failing closed with `BLOSSOM_HASH_MISMATCH` on tampering), and (d) strict safe Markdown rendering (zero raw HTML, zero inline JS/SVG, zero auto-invoked wallet/phishing links).
5. **Scoped Learner Progress & Graduation Badges (Zero Global Beneficiary Leakage):**
   - **Self-Encrypted Learner Progress (`NIP-78` `kind:30078` + `NIP-44`):** Bookmarks, completed lessons, and audio playback positions are **NIP-44 self-encrypted** strictly to the learner's own Nostr key and tagged `["-"]` (NIP-70), ensuring neither relay operators nor public relays can profile a mother's study history.
   - **Community-Scoped Graduation Badges (`NIP-58` `kind:30009` / `kind:8` / `kind:30008`):** Graduation badges are defined and awarded by the local Community Board / Educator `npub` **exclusively on the authenticated Community Relay with NIP-70 (`["-"]`) protection**. Beneficiary cohorts (e.g., all "Bitcoin Babies Graduates" in a town) are **never leaked onto public Nostr relays**, while preserving sovereign opt-in portability if a learner intentionally exports a credential later.

---

### 2.4 Decoupled Merchant Identity & Delegated Staff / Receive-Only Cashier POS Seam (`SEC-P1-004`)

Carrying forward the validated legacy domain insight (`LEGACY_AUDIT_BITCOIN_BABIES_DASHBOARD.md:81`) and mitigating `SEC-P1-004` (owner vs. cashier key compromise, impersonation, and invoice-swap fraud), the architecture enforces a strict **three-actor identity and capability seam**:

| Actor / Capability Tier | Cryptographic Identity & Key Custody | Permitted Capabilities | Strict Security Boundaries (`SEC-P1-004`) |
|---|---|---|---|
| **(a) Personal Member Identity** | **Personal `npub`** + Personal Wallet Seed (on owner's personal device keystore) | Ordinary community participation: Townsquare social posts, private NIP-17/59 DMs, Classroom study, personal Bitcoin savings & Zaps | Holds **zero** `verified_merchant` publishing privileges and **zero** shared keys with shop operations or staff devices. |
| **(b) Shop / Merchant Identity (Owner)** | Dedicated **Shop / Merchant `npub`** + isolated **Shop Treasury Wallet Seed** (owner device keystore + Spend PIN/Biometric Lock + verified 12-word backup) | Holds local Steward-issued, revocable **`verified_merchant` role (NIP-43) & `Verified Merchant` badge (NIP-58)**; signs **Marketplace listings & time-bounded Discount Campaigns (`NIP-99` `30402`/`30403` + `NIP-40`)**; signs & binds the shop's verified **HTTPS-only payment destination** (`lud16` / LNURL-pay / Spark receive descriptor); authorizes/revokes cashier POS devices; controls treasury spending | Relay rejects Discount/Marketplace offer events unless signed by an active `verified_merchant` `pubkey`; any sudden change to bound payment target triggers client anti-swap warnings; Stewards can revoke instantly if device is lost or merchant commits fraud. |
| **(c) Receive-Only Cashier POS *(MVP Step 1 -> Phase 2 Extensible)*** | **Non-Spendable POS Capability** provisioned by Shop Owner (watch/receive-only checkout binding to the Shop's verified receive endpoint + Shop `npub` identity reference; **zero treasury spend seed on cashier device**) | **MVP Step 1:** Enter local fiat amount (`KSH`/`BIF`/`PKR`), auto-convert to sats, display verified **BOLT11 / BIP-21 / Spark Unified QR** checkout invoices payable directly to the Shop Treasury, and confirm checkout settlement status in real time | **Zero access to Shop Treasury spend keys**, zero ability to withdraw funds, zero ability to alter the Shop's bound payout address, and zero ability to forge Merchant identity credentials. Revoking a lost/departed staff device requires **zero treasury seed rotation**. |

- **Anti-Swap Customer Checkout Invariant (`SEC-P1-004`):** When any community member scans a Merchant Discount or Cashier POS QR, the wallet checkout confirmation screen MUST verify the Shop's signed payment-target binding and render: (1) the **Verified Merchant Badge + registered shop name** (derived from the Steward-signed role/badge, never mutable reply text), (2) the **exact decoded invoice amount in both sats and local currency**, flagging mismatches against advertised discount prices, and (3) a hard warning banner on any unverified `pubkey` or out-of-band invoice pasted in comments/DMs.
- **Phase 2 Extensibility Seam (`MerchantDelegationPort`):** All shop POS and campaign-publishing permissions sit behind an explicit, stack-neutral **`MerchantDelegationPort`** interface. MVP Step 1 ships strictly **Owner + Receive-Only Cashier POS**; Phase 2 can cleanly layer granular, revocable delegated staff roles (e.g., *Cashier: receive-only*, *Shift Manager: receive + publish draft/active discounts via scoped relay delegation*, *Owner: full treasury spend + payout changes + staff revocation*) with zero breaking changes to Shop Treasury custody or NIP-99 event schemas.

---

## 3. Multi-Community Onboarding & Relay Topology

### 3.1 System Topology Diagram ("Community = Nostr Relay" + Dual-Scope Client)

```mermaid
flowchart TD
    subgraph Client["Project_Communty_App Client (Mobile-First + Desktop)"]
        UI["UI Modules: Onboarding / Wallet / POS / Townsquare / Marketplace / Classroom / Board"]
        Core["Zero-I/O Protocol Core (Event Validation, Scope Firewall, Educator & Merchant Verify, NIP-17/59 Only)"]
        Adapters["Mockable Adapter Seams: RelayPort, SignerPort, WalletPort, MediaPort, AdmissionPort, PushPort"]
        Keystore["OS Hardware Keystore (Separated Wallet Seed & Nostr Key Never Leave Device)"]
        UI --> Core --> Adapters
        Adapters --> Keystore
    end

    subgraph FedEdu["Canonical Curriculum Authority (Optional Upstream Federation)"]
        EduSrc["Canonical Publisher npub (NIP-23 Lessons + NIP-51 Syllabi + Public Blossom SHA-256)"]
    end

    subgraph CommA["Community A Relay (e.g., Bitcoin Babies — BYOR or Managed)"]
        RelA["Compliant Nostr Relay (NIP-42 REQ+EVENT, NIP-17/59, NIP-23/29/40/43/51/56/57/58/70/86/99)"]
        BlosA["Two-Class Blossom Media (Public Classroom vs. E2EE/Auth-Gated Private + EXIF Strip)"]
        ModA["Private Mod Queue + Educator/Merchant Allowlists + Hash-Chained Audit Log + Rate Limiter"]
        RelA --- BlosA
        RelA --- ModA
    end

    subgraph CommB["Community B Relay (2nd/3rd Independent Community)"]
        RelB["Compliant Nostr Relay (Same Protocol Contract — Zero App Code Changes)"]
        BlosB["Two-Class Blossom Media Store"]
        RelB --- BlosB
    end

    subgraph PublicNostr["International Scope (User-Chosen NIP-65 Relays)"]
        PubRel["Public Nostr Relays (kind:1, 3, 6, 7, 9735 — Zero Local Scope Leakage)"]
    end

    subgraph MinInfra["Minimal Non-Nostr Infrastructure (Swappable, Zero GPS Services)"]
        Dir["Signed Community Directory (Pre-Join Directory Card Only: Name + Aggregate Counts)"]
        Push["Zero-Content Blind Push Bridge (Android FCM/UnifiedPush + iOS APNs)"]
        Pay["Bitcoin / Spark L2 Rail (Spark Operators + SSP LNURL/Zap Bridge + Fiat Rates)"]
    end

    Adapters -->|"Community Scope Only (NIP-42 REQ+EVENT + NIP-70)"| RelA
    Adapters -.->|"Switch / Multi-Community"| RelB
    Adapters -->|"International Scope Only (Explicit User Switch)"| PubRel
    Adapters -->|"Two-Class Blossom Upload/Fetch (EXIF Stripped)"| BlosA
    Adapters -->|"Directory Card Only (Zero GPS)"| Dir
    EduSrc -->|"Allowlisted Pull Mirror (NIP-23/51)"| RelA
    EduSrc -.->|"Allowlisted Pull Mirror (Independent)"| RelB
    RelA -->|"Wake-Only Subscription"| Push
    Push -.->|"Zero-Content Blind Push Wake"| Client
    Adapters -->|"Non-Custodial Spark / BOLT11 / HTTPS LNURL / POS"| Pay
    Pay -->|"Publishes kind:9735 Zap Receipt"| RelA
```

---

### 3.2 Zero-Code Onboarding for Community #2, #3, and #100

Every community is represented purely by a **Relay URL** (`wss://<community-host>`) whose standard **NIP-11 Relay Information Document** (`GET https://<community-host>/` with `Accept: application/nostr+json`) advertises a versioned Circular-Economy Capability Profile (supported NIPs, Blossom endpoint URL, pre-join **Community Directory Card** fields limited to community name + aggregate counts only, admission mode `invite_qr | wot_vouch | probation_lobby`—strictly **zero GPS**, default local currency code, and supported languages).

Adding a new community requires **zero client code changes and zero app-store releases**, via two first-class deployment paths:

| Onboarding Path | Target Community | Provisioning Flow | Sovereignty & Exit Portability |
|---|---|---|---|
| **Path A: Bring-Your-Own-Relay (BYOR)** | Tech-capable circular economies running their own VPS, Raspberry Pi / Start9 / Umbrel node, or custom compliant relay | 1. Deploy any relay matching the Circular-Economy Relay Blueprint (fail-closed NIP-42 on `REQ`+`EVENT`, NIP-17/59, NIP-23/29/40/43/51/56/57/58/70/86/99 + Two-Class Blossom).<br>2. Set `OWNER_PUBKEY` (founder), initial Trusted Educator `npub` allowlist, and community NIP-11 Directory Card metadata.<br>3. Mint short-TTL Steward/Merchant Join QR codes (`nostr+community://<host>?invite=<code>`) and/or submit signed Directory Card listing to the Open Community Directory. | **100% Sovereign.** Community owns domain, keys, database, and Blossom blobs from Day 1. |
| **Path B: Managed "Relay-in-a-Box" (Self-Service)** | Grassroots communities with zero DevOps staff (non-technical local leaders) | 1. Community founder opens "Start a Community" in-app -> signs a provisioning request with their Nostr key.<br>2. Managed multi-tenant host (using Buzz's **host-authoritative tenancy** pattern: `<slug>.communities.<host>`) provisions an isolated fail-closed tenant, binds the founder's `npub` as NIP-43 `owner`, auto-creates starter NIP-29 channels (`#announcements`, `#townsquare`, `#marketplace`, `#board-private`), and configures local currency, Trusted Educator allowlist, and QR Invite / WoT Vouch admission rules.<br>3. Founder shares short-TTL Steward/Merchant Join QRs or enables Neighbor WoT Vouching + Probation Lobby. | **Zero Lock-In.** Founder can export all community Nostr events (JSONL) + Blossom SHA-256 blobs + NIP-43 roster at any time and migrate to a BYOR host while keeping all member `npub` identities intact (`SEC-P1-008`). |

---

### 3.3 User Onboarding & Zero-GPS Trust-Based Admission (`ARCH-Q2` RESOLVED)

Per `ARCH-Q2` and `SEC-P1-002`, **GPS is permanently removed as an AuthZ/admission gate** (zero GPS coordinates transmitted, stored, logged, or published anywhere in the system). Onboarding combines 1-step sovereign key setup with physical-presence and social-trust admission:

1. **Step 1 — Instant Sovereign Setup (1 Tap, Separated Keys — `ARCH-Q1`):** User opens app -> device OS hardware keystore generates an independent **Nostr Identity Keypair** and an independent **Bitcoin Wallet Root Seed** -> optional display name/avatar (`kind:0`, strictly scope-separated) & language selection (`en`, `fr`, `sw`, `ur`). Zero-balance social/Classroom browsing works immediately; **Progressive Backup Gating** requires completing the guided 12-word wallet backup (plus optional NIP-49 encrypted Nostr backup) before receiving/holding above a low micro-balance threshold or activating merchant payouts (`SEC-P1-001`).
2. **Step 2 — Pre-Join Discovery & Zero-GPS Trust-Based Admission (`ARCH-Q2` / `SEC-P1-002`):**
   - **Pre-Join Public Visibility Boundary:** Before admission, public directory listings and unauthenticated endpoints expose strictly the **Community Directory Card (community name + aggregate counts only)**—zero member rosters, private feeds, or beneficiary PII. Community relays enforce **NIP-42 AUTH + membership checks on BOTH `REQ` (reads) and `EVENT` (writes)** (`SEC-P1-003`).
   - **Path 1 — In-Person Steward / Merchant QR Invite Codes *(Primary)*:** Local Community Stewards or verified physical shop merchants generate short-TTL (e.g., 15 min–24h), single-use or small-cap cryptographic **NIP-43 invite claims** scanned in person at clinics, meetups, or shops -> client connects via NIP-42 -> submits NIP-43 **`kind:28934`** with `["claim", "<code>"]` -> relay verifies code, logs issuer audit trail, adds user to `kind:13534` roster at the invite's designated role, and auto-joins default NIP-29 channels (`auto_join`). Stewards can revoke leaked QRs instantly.
   - **Path 2 — Neighbor Web-of-Trust (WoT) Vouching *(Primary)*:** An established, non-probationary community member vouches for a newcomer's `npub` via a signed relay admission request -> enforced with per-member monthly vouch quotas, new-member vouching cooldowns, and accountability linkage (abusive vouched accounts trigger review/pause of the voucher's privilege).
   - **Path 3 — Manual Directory Selection + Closed-Relay Probation Lobby *(Fallback)*:** A newcomer without an invite code selects their community manually from the Directory Card and enters a strictly isolated, unprivileged **Probation Lobby** (can view public welcome info & explicit open Classroom previews only; **zero** access to member roster, private Townsquare posts, Marketplace writes, or DMs) until admitted via Path 1 or Path 2.
3. **Step 3 — Multi-Community Membership:** Users may join multiple communities; their joined community list syncs privately across devices via **NIP-78 (`kind:30078`) + NIP-44 self-encrypted** data (`["-"]` NIP-70). Switching active communities swaps the active `CommunityRelayPool` cleanly with zero cross-community state bleed.

---

### 3.4 Community Board & Role Boundaries (Strict Per-Community Scoping)

Roles are **strictly per-community**—holding `board_admin` on Relay A confers **zero** authority on Relay B.

| Role (NIP-43 `kind:33534` / `13534`) | Scope & Grant Mechanism | Permitted Capabilities | Explicit Restrictions |
|---|---|---|---|
| **`owner` (Founder / Multisig Custodian)** | Community-wide; bootstrapped at relay creation, transferable via signed admin protocol | Appoint/remove `board_admin`s, edit NIP-11 Directory Card profile, manage admission policy (QR invite TTLs / WoT vouch quotas), Trusted Educator allowlist, quotas, and full community data export | Last-owner guard prevents orphaning community; fail-closed auth invariant cannot be disabled silently; all actions written to immutable signed audit log (`SEC-P1-008`). |
| **`board_admin` (Community Board)** | Community-wide; granted by `owner` or Board governance | Post to read-only `#announcements`, manage **Trusted Educator `npub` Allowlist** & canonical curriculum subscriptions (§2.3), grant/revoke `moderator`, `educator`, `verified_merchant` (bound to Shop `npub`), `program_member` roles & NIP-58 badges, mint/revoke short-TTL NIP-43 QR invites, resolve NIP-56/17 reports, ban/timeout | Cannot demote `owner`; cannot read private NIP-17/59 E2EE DMs or access any member's wallet/keys. |
| **`moderator`** | Community-wide or channel-scoped (NIP-29 `39001`) | View private NIP-56 (`kind:1984`, NIP-17/59 wrapped) report queue & BUD-09 media reports, delete abusive events (`kind:9005`), trigger Blossom SHA-256 deny-list takedowns (`SEC-P1-005`), issue temporary timeouts, resolve reports | Cannot grant admin/merchant/educator roles or alter relay-wide configuration; all actions written to immutable audit log. |
| **`educator` (Local) & Allowlisted `Canonical Publisher npub`** | Community-wide via Board-pinned **Trusted Educator `npub` Allowlist** (§2.3) | Canonical Publisher `npub` publishes upstream addressable `NIP-23` (`30023`) lessons + `NIP-51` (`30004`) syllabi mirrored by relay; Local `educator` authors local translations (referencing upstream `a`-tags), custom lessons, Blossom classroom audio/images, and community-scoped `NIP-58` (`kind:8`, NIP-70) graduation badges | Cannot moderate Townsquare or alter community roles unless separately granted; non-allowlisted pubkeys are rejected at both relay write-policy and client verification (`SEC-P1-005`). |
| **`verified_merchant` (Shop `npub`)** | Community-wide on dedicated **Shop/Merchant `npub`** decoupled from Personal `npub` (§2.4); granted by Board after physical verification | Autonomously create/update/expire Marketplace listings & Merchant Discount Campaigns (`kind:30402` + NIP-40) with verified community badge; bind verified HTTPS-only payment targets; provision/revoke **Receive-Only Cashier POS** devices | Bound by relay per-merchant spam rate quotas; zero raw HTML/SVG/phishing links; cannot self-approve verification or impersonate Board announcements; staff POS devices hold zero spend keys (`SEC-P1-004`). |
| **`program_member` / `neighbor`** | Community-wide; granted via Steward/Merchant short-TTL QR Invite or Neighbor WoT Vouching (**zero GPS**) | Participate in open Townsquare channels, send/receive Zaps & POS payments, browse Marketplace/discounts, study Classroom lessons (private NIP-78/44 progress), submit anonymous NIP-56/17 reports, send **NIP-17/59 E2EE DMs** (NIP-04 forbidden), vouch for newcomers once past probation cooldown | Cannot post to read-only `#announcements`, publish Classroom lessons, or publish Verified Merchant discounts; newly admitted probationary members face tighter posting/upload rate limits (`SECURITY_BASELINES.md`). |
| **`probation_lobby` / Pre-Join** | Unprivileged pre-admission boundary | Pre-join discovery sees strictly **Community Directory Card (name + aggregate counts only)**; Probation Lobby sees public welcome card + explicit open Classroom preview only | **Zero** access to member roster, private community feed, DMs, writes, uploads, or reports (`NIP-42` enforced on both `REQ` and `EVENT`). |

---

## 4. R3 (Automated Bug-Fixing) Structural Seams & Blast-Radius Preview

Per [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) (Pillars R3.1–R3.8) and `SEC-P1-009`, automated bug-fixing requires **acyclic module boundaries**, **zero-network deterministic local testing**, **typed error codes**, **`trace_id` propagation**, **PII-redacted telemetry**, and **Blast-Radius Tiers 1–3**.

### 4.1 Mandatory Stack-Neutral Protocol-Adapter Seams

All application business logic MUST depend **only** on pure domain interfaces (ports), never directly on WebSocket libraries, crypto primitives, wallet SDKs, HTTP clients, or OS push/storage APIs:

| Structural Seam (Port) | Owned Responsibility | Injected Non-Determinism & Deterministic Local Test Double (R3.2) | Key Invariants Enforced at Seam |
|---|---|---|---|
| **1. `CoreProtocolEngine`** *(Zero-I/O Pure Module — Buzz `buzz-core` pattern)* | NIP-01/17/23/29/40/43/51/57/58/59/70/78/99 parsing & validation, dual-scope routing firewall, Trusted Educator allowlist & Merchant payment-target binding checks, RBAC policy, NIP-40 expiry filtering | **Zero I/O.** Pure functions taking explicit `now_unix` (`ClockPort`) and immutable event inputs -> sub-millisecond unit tests. | **Scope Firewall:** Rejects any `LOCAL_COMMUNITY` / `["-"]` (NIP-70) / `h`-tag event or local `kind:0`/`3`/`10002` metadata from entering `PublicRelayPool`; rejects legacy **NIP-04** events (`SEC-P1-003`, `SEC-P1-008`). |
| **2. `RelayTransportPort`** | WebSocket lifecycle, **NIP-42 auth challenge/response on BOTH `REQ` and `EVENT`**, `EVENT`/`REQ`/`EOSE`/`CLOSED`/`OK` framing, dual-pool management (Community vs. Public) | `InMemoryFakeRelay` supporting scripted NIP-42 challenges, replay/URL-mismatch rejections, out-of-order frames, `CLOSED` disconnects, and latency injection with zero network calls. | Verifies `kind:22242` `relay` tag matches exact connected `wss://` URL before signing; enforces **subscribe-before-backfill** overlap; attaches `trace_id` to client diagnostics without altering signed event bytes (`SEC-P1-003`). |
| **3. `SignerAndKeyCustodyPort`** *(Tier-1 Critical)* | **Separated** Wallet Root Seed vs. Nostr Identity Key generation, Schnorr signing, NIP-17/59/44 encrypt/decrypt, NIP-49 (`ncryptsec`) Nostr export, OS hardware keystore binding, Spend PIN/Biometric gate | `EphemeralTestSigner` using deterministic seeded test keys in memory (never touches OS keystore or real keys). | Enforces **zero** coupling between social Nostr signing and Wallet Root Seed; forbids `localStorage`/cloud-UID storage; raw `nsec`/mnemonic bytes **never** cross into UI state, logs, or telemetry (`ARCH-Q1`, `SEC-P1-001`). |
| **4. `WalletPaymentPort`** *(Tier-1 Critical; pairs with Phase 2 `MerchantDelegationPort`)* | Non-custodial balance/history (Spark L2 candidate), encrypted recovery-bundle persistence & dust-exit threshold checks, BOLT11 / HTTPS-only LNURL parse & pay, **Receive-Only Cashier POS** invoice creation, anti-swap checkout binding, NIP-57 Zaps, fiat conversion | `DeterministicMockWalletRail` simulating instant Spark transfers, SSP offline-receive callbacks, Receive-Only POS sessions, payment-target mismatch traps, dust-exit warnings, insufficient funds, expired invoices, and fixed exchange rates. | Idempotency key required on every payment send; enforces Progressive Backup Checkpoint; Receive-Only POS mode holds **zero** spend keys; zero live sats or live Spark Operators in CI/R3 sandboxes (`SEC-P1-004`, `SEC-P1-007`). |
| **5. `MediaBlobPort`** *(Two-Class Blossom Adapter)* | Two media classes (Public Classroom/International vs. Private Community/DM via client-side E2EE or auth-gated community Blossom with auto-mirroring disabled), **client + server EXIF stripping**, SHA-256 hashing & Classroom integrity verification, `kind:24242` BUD-11 auth, BUD-09 abuse reporting, strict MIME/magic-byte allowlist (zero SVG/HTML/JS), offline audio/image cache | `InMemoryBlossomStore` verifying SHA-256 content-addressing, EXIF-strip enforcement, private-mirror blocks, upload quotas, corrupt hashes, and offline cache hits. | Fails closed on SHA-256 mismatch (`BLOSSOM_HASH_MISMATCH`), disallowed MIME, or unstripped EXIF; blocks public auto-mirroring of private community/DM blobs (`SEC-P1-005`). |
| **6. `AdmissionPort`** *(Zero GPS — replaces `AdmissionAndGeoPort`)* | Pre-join **Community Directory Card** fetch (name + aggregate counts only), Steward/Merchant short-TTL NIP-43 QR Invite parsing & `kind:28934` claim redemption, Neighbor WoT Vouch verification, Probation Lobby state transitions | `MockAdmissionAdapter` with injected clock (`ClockPort`) and scripted `VALID_INVITE` / `EXPIRED_INVITE` / `REVOKED_INVITE` / `WOT_VOUCHED` / `WOT_QUOTA_EXCEEDED` / `PROBATION_LOBBY` responses. | **Zero location/GPS sensor dependency**; enforces strict zero-GPS-egress and pre-join Directory Card visibility cap (`ARCH-Q2`, `SEC-P1-002`). |
| **7. `PushNotificationPort`** | Opt-in registration/teardown for **zero-content blind wakeup** pushes (Android FCM/UnifiedPush + iOS APNs), ephemeral token TTL refresh, local fetch-on-wake trigger | `MockPushBridgeAdapter` verifying opaque wakeup payloads, opt-out silence, token revocation on logout, and per-recipient burst coalescing. | Enforces **zero** message body, sat amounts, sender names, community titles, or IP addresses in push payloads/registrations (`SEC-P1-006`). |

### 4.2 Typed Error Taxonomy & PII-Redacted Observability Hooks (R3.3)

Every failure crossing a seam MUST emit a stable, documented `error_code`, owning `module_boundary`, and `trace_id` (while passing through a mandatory PII/Secret Redaction Gate before logs/telemetry reach any human dashboard or future R3 agent):

- **Illustrative Typed Error Codes:**
  - `RELAY_AUTH_CHALLENGE_FAILED`, `RELAY_MEMBERSHIP_DENIED`, `RELAY_SCOPE_LEAK_BLOCKED`, `RELAY_KIND_UNSUPPORTED`, `RELAY_NIP04_FORBIDDEN`, `RELAY_RATE_LIMITED`
  - `WALLET_INSUFFICIENT_BALANCE`, `WALLET_BACKUP_REQUIRED`, `WALLET_INVOICE_EXPIRED`, `WALLET_PAYMENT_TARGET_MISMATCH`, `WALLET_DUST_EXIT_WARNING`, `WALLET_SSP_UNREACHABLE`, `WALLET_ZAP_RECEIPT_INVALID`, `MERCHANT_POS_SPEND_FORBIDDEN`
  - `BLOSSOM_HASH_MISMATCH`, `BLOSSOM_QUOTA_EXCEEDED`, `BLOSSOM_MIME_REJECTED`, `BLOSSOM_PRIVATE_MIRROR_BLOCKED`
  - `ADMISSION_INVITE_EXPIRED`, `ADMISSION_INVITE_REVOKED`, `ADMISSION_WOT_QUOTA_EXCEEDED`
  - `CLASSROOM_CURRICULUM_MISSING_LESSON`, `CLASSROOM_UNTRUSTED_EDUCATOR`, `MARKETPLACE_DISCOUNT_EXPIRED`
- **Mandatory Pillar R3.3 Redaction Deny-List (`SEC-P1-009` — Zero Exceptions):** BIP-39 mnemonics, raw wallet seeds, Spark key shares & recovery bundles, Nostr `nsec` / private keys, NIP-42 (`kind:22242`) & NIP-98 auth signatures/challenges, invite tokens, push device tokens, BOLT11 invoices/preimages/payment memos, LNURL secrets, any accidental GPS coordinates / fine geohashes, EXIF metadata, NIP-17 DM plaintexts & ciphertexts, NIP-78 self-encrypted progress plaintexts, NIP-56 reporter pubkeys/report text, member legal names/phone numbers/emails/baby birthdates, and IP addresses.

### 4.3 Preliminary Blast-Radius Tier 1–3 Map (Baseline for Phase 3 Architecture — Aligned with `SEC-P1-009`)

| Blast-Radius Tier | Covered Modules & Boundaries | Future R3 Agent Policy (`AUTOMATED_BUGFIX_PREREQUISITES.md` §R3.4 & §R3.7) |
|---|---|---|
| **Tier 1 (Critical / Human-Only)** | `SignerAndKeyCustodyPort` (separated Wallet Seed & Nostr key custody, OS keystore, NIP-49/46/55 signer bridge), `WalletPaymentPort` (Spark L2 engine, recovery-bundle persistence, payment execution, anti-swap payment-target verification, Receive-Only POS spend-isolation boundary), NIP-42 (`REQ`+`EVENT`) / NIP-43 / NIP-29 AuthZ, RBAC, Steward QR / WoT admission, Trusted Educator & Verified Merchant allowlist verification, NIP-70 Dual-Scope Anti-Leak Firewall, NIP-17/59 E2EE cryptography & NIP-04 rejection, private media E2EE, EXIF stripping & Blossom upload validation, R3.3 PII Redaction Gate, relay/DB schema migrations, `.agents/` governance & CI security gates | **Read-only for automated bug-fix agents (`HITL_REQUIRED` always).** Zero autonomous edits. |
| **Tier 2 (Core Domain)** | `RelayTransportPort` sync/reconnect logic, Townsquare feed/thread aggregation, Marketplace/NIP-99 & NIP-40 campaign indexing, Federated Classroom NIP-23/51 authoring/mirroring & local translation pairing, `MediaBlobPort` Blossom caching, `PushNotificationPort` blind-wake coordination | Scoped fix proposals allowed only in isolated `branch`/`share` worktrees with failing-then-passing regression tests + `qa-strategist` + `code-reviewer` + `security-auditor` + **Human** merge approval. |
| **Tier 3 (Isolated Leaf / UI / Docs)** | Pure formatting utilities (sats/fiat formatting, relative timestamps, coarse shop neighborhood labels), isolated 6-state UI presentation views (`loading/empty/error/offline/permission-denied/rate-limited`), localization strings (`en/fr/sw/ur`), test fixtures & docs | Eligible for bounded automated fix PRs (subject to diff-size cap + full CI + independent QA/Code-Review `PASS`). |

---

## 5. Phase 1 Decisions & Open Questions Register (Phase 2–3 Hand-Off Inputs)

To maintain strict **Tech-Stack-Open** discipline during Phases 1–2, all concrete technology choices remain **`Deferred` until Phase 3**. Phase 1 structural resolutions and remaining Phase 2–3 hand-off items:

| ID | Status | Architectural Decision / Open Question | Owning Roles | Target Gate |
|---|---|---|---|---|
| **ARCH-Q1** | **`RESOLVED` (Phase 1)** | **1-Step Onboarding Key Custody (`SEC-P1-001`):** **Separated Wallet Root Seed vs. Nostr Identity Key** inside OS hardware keystore baseline; NIP-49 (`ncryptsec`) encrypted Nostr backup + guided 12-word wallet backup (Progressive Backup Gating + Spend PIN/Biometric lock + Hide-Balance mode); zero `localStorage` or cloud-UID escrow. (See **§2.2**.) | `security-auditor` + `design` + `architect` -> **Human** | Phase 1 Gate *(Closed)* |
| **ARCH-Q2** | **`RESOLVED` (Phase 1)** | **Community Admission Without GPS (`SEC-P1-002`):** **GPS permanently removed as an AuthZ/admission gate.** Replaced by Steward/Merchant short-TTL NIP-43 QR Invite Codes + rate-limited Neighbor WoT Vouching + strict closed-relay Probation Lobby; zero GPS transmitted/stored/logged/published; public pre-join visibility strictly limited to **Community Directory Card (name + aggregate counts only)**. (See **§3.3**.) | `security-auditor` + `brainstorm` + `design` + `architect` -> **Human** | Phase 1 Gate *(Closed)* |
| **ARCH-Q3** | `OPEN` | **Spark L2 Operator/SSP, Recovery Bundles, Dust-Exit & LNURL-pay Contract (`SEC-P1-007`, `SEC-P1-004`):** Specify vendor-neutral Phase 2 integration contracts and Phase 3 scoring criteria for Spark encrypted recovery-bundle durability, Bitcoin L1 dust-limit unilateral exit thresholds & leaf consolidation, operator diversity/auditability, honest micro-balance risk disclosures, HTTPS-only offline-receive LNURL-pay/POS checkout, and fallback modes (BOLT11/NWC). | `architect` + `security-auditor` + `deploy-ops` + `qa-strategist` | Phase 2–3 Gate |
| **ARCH-Q4** | `OPEN` | **Android-First Zero-Content Blind Push Bridge (`SEC-P1-006`):** Specify Phase 2 contract and Phase 3 evaluation (FCM vs. UnifiedPush / self-hostable wake relays) enforcing zero-content blind wakeup payloads (zero amounts, names, or message bodies on push providers or locked shared phones), ephemeral token TTL, opt-out toggle, zero IP logging, and per-community least-privilege scoping. | `architect` + `deploy-ops` + `security-auditor` | Phase 2–3 Gate |
| **ARCH-Q5** | `OPEN` | **Circular-Economy Relay Implementation Candidates (`SEC-P1-003`, `SEC-P1-008`):** Formally score lightweight composable relay archetypes (single-binary/embedded-DB BYOR + optional host-routed Managed Relay-in-a-Box) in `PHASE_3_STACK_EVALUATION_MATRIX.md` against mandatory fail-closed NIP-42 on `REQ`+`EVENT`, NIP-17/59-only (forbidding NIP-04), Trusted Educator allowlist mirroring (**§2.3**), Verified Merchant write-gating (**§2.4**), Probation Lobby isolation, multi-steward audit logs, and WebSocket/DoS rate limits. | `architect` + `deploy-ops` + `qa-strategist` -> **Human** | Phase 3 Gate |
| **ARCH-Q6** | `OPEN` | **Two-Class Blossom Media Policy, EXIF Stripping & Abuse/CSAM Takedown Contract (`INT-06`, `SEC-P1-005`, `OQ-SEC-03`):** Finalize private community/DM media mode (client-side E2EE before Blossom upload vs. auth-gated community Blossom with auto-mirroring disabled), mandate client+server EXIF stripping, strict MIME/magic-byte allowlists (zero SVG/HTML/JS), per-role upload quotas, BUD-09 reporting + SHA-256 deny-list, and async malware/CSAM scanning & takedown SLA (`INT-06`). | `security-auditor` + `deploy-ops` + `architect` + `design` | Phase 2 Gate |
| **ARCH-Q7** | `OPEN` | **Phase 2 Delegated Merchant Staff Roles Extension (`SEC-P1-004`):** Extend MVP Step 1 **Receive-Only Cashier POS** (**§2.4**) via `MerchantDelegationPort` to granular, revocable delegated staff capabilities (e.g., Shift Manager draft/publish discount authority) without exposing Shop Treasury spend keys. | `architect` + `security-auditor` + `design` | Phase 2 Gate |
