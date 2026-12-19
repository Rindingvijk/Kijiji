# Wallet-Bound Lightning Addresses (`lud16`), `NIP-57` Zaps & Unified `kind: 0` Profiles

- **Document Status:** `Phase 5 Amended Architecture Specification (Batch 1 Amendment 2026-12-19 Approved by Founder Ramon Korpel — Permanent Kijiji Default LN Address & Zap UX; Aligned with Accepted ADR-0006; SEC-P4S5-01..SEC-P4S5-10 Preserved)`
- **Owner Role:** `architect` (Exclusive Write Path: `docs/architecture/LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md`)
- **Date:** `2026-12-13` *(Amended `2026-12-19` — Batch 1 Human-Approved)*
- **Requested By:** Human Operator (Ramon Korpel) — Pre-Slice 5 Architectural Deep-Dive & Batch 1 Amendment
- **Aligned Accepted ADRs:**
  - [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md) (Flutter + Shared Rust Core, Replaceable `AppRuntimeFacade`, Zero Web Seed Custody)
  - [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md) (`breez-sdk-spark` behind `WalletPaymentPort`, `rust-nostr`, Bitcoin-only hygiene, `CR-P3-07` FOSS API key hygiene, `SEC-P3-05` `ClockPort` timer isolation)
  - [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md) (Rust `Axum` + `sqlx` Community Relay + Embedded Blossom, `NIP-42` `REQ`+`EVENT`, `NIP-29` `h`+`d`-tag ACL & live `CLOSED` revocation)
  - [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) (Blind Push `INT-02`, EXIF strip, `Caddy` TLS, R3.3 16-class redaction)
  - [`ADR-0006`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) (Kijiji Neutral Platform Separation, Interim Platform Domain `rindingvijk.com` pending `<PENDING_FINAL_KIJIJI_DOMAIN>`, Single Active Community + Zero-GPS PoP, Amendment 1)
- **Upstream Baselines:**
  - [`docs/architecture/PHASE_2_INTEGRATION_CONTRACTS.md`](PHASE_2_INTEGRATION_CONTRACTS.md) (`INT-01`, `INT-03`, `INT-04`, `INT-05`, `INT-06`, Decisions A1–A5)
  - [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](BOUNDED_CONTEXTS_AND_TIER_MAP.md) (`BC-01`–`BC-08`, `DAG-01`–`DAG-05`, Blast-Radius Tiers 1–3)
  - [`docs/design/DESIGN.md`](../design/DESIGN.md) (Master-Shell v2 Espresso/Warm-Paper/Sun-Gold borderless card grammar)

> **Batch 1 Amendment Notice (`2026-12-19` — Explicitly Approved by Founder Ramon Korpel; Mirror in [`ADR-0006` §8](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md#8-amendment-1-2026-12-19--permanent-kijiji-default-ln-address--zap-ux)):**
> 1. **Reverses Community-Domain-First Auto-Default:** On backup activation (`LockedUnbacked -> Active`), every **Personal** profile AND every **Verified Shop** profile (on its separate Shop Spark vault) now **ALWAYS** provisions its **Permanent Kijiji Platform Address** (`<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>`, mapped in Rust to `DEFAULT_FALLBACK_LNURL_DOMAIN` — interim `rindingvijk.com` per `ADR-0006` §4.1 pending `<PENDING_FINAL_KIJIJI_DOMAIN>`) first as the **default active address**. Community custom domains (`Mode A`/`Mode B`) advertised in `NIP-11` are strictly **opt-in Community Aliases** bound simultaneously to the exact same Spark wallet, with explicit active-default switching in Settings -> Profiles, mandatory Shop PIN + 72h customer safety notice (`payoutTargetChangedRecently`) on Shop switches, and **Automatic Safe Fallback** back to the Permanent Kijiji Address on permanent leave/move, revocation, or domain unavailability.
> 2. **Locks Client `NIP-57` Zap UX Contract (Batch 1 + Slice M2.3):** 1-tap `⚡` on Townsquare posts performs instant **Quick-Zap** at configurable default (e.g., `21 sats`; zero PIN below Quick-Zap threshold, PIN required above threshold or on safety warning); long-press `⚡` on posts OR tapping `Zap` on `PublicProfileSheet` opens a compact **Zap Sheet** (`21` / `100` / `500` / custom sats + optional `<= 140` char comment, hidden/stripped on restricted private channels per `NEG-01`). All `SEC-P4S5-01`..`SEC-P4S5-10`, `NEG-01`, `NEG-09`, `NEG-15`, and `NEG-19` invariants remain 100% preserved.

---

## 0. Executive Summary & Non-Negotiable Architectural Invariants

This specification defines the end-to-end architecture for **wallet-bound non-custodial Lightning Addresses (`lud16`)**, **conflict-free `NIP-57` Nostr Zaps across closed `NIP-42` communities and public international relays**, and a **unified `kind: 0` Profile architecture** (hosting Personal & Shop profiles cleanly in one Settings entry, clickable everywhere in the app), updated per the **2026-12-19 Batch 1 Amendment** and **`ADR-0006` (`NEG-19` neutral platform separation)**.

Seven binding invariants govern every client, relay, and test artifact:

1. **Permanent Kijiji Platform Address Always Default, Strictly Respecting Decision A2 (`NEG-09`):** Every member's `lud16` binds directly to their non-custodial Spark wallet (`WalletPaymentPort`). On backup activation (`LockedUnbacked -> Active`), every **Personal** profile AND every **Verified Shop** profile (on its independent Shop Spark vault) **ALWAYS** provisions its permanent Kijiji platform address (`<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>`, mapped in Rust to `DEFAULT_FALLBACK_LNURL_DOMAIN` — interim `rindingvijk.com` per `ADR-0006` §4.1 pending `<PENDING_FINAL_KIJIJI_DOMAIN>`) first as the **default active address**. This lifetime address follows the member across community visits, moves, or community shutdowns and never expires. Community custom domains (`Mode A`/`Mode B`) advertised in `NIP-11` are **strictly optional Community Aliases** claimed and activated only by explicit member choice. **Crucially, while `WalletBackupState == LockedUnbacked`, the handle is strictly *reserved* on the Community Relay and `lud16` stays `null` — live LNURL registration triggers automatically only when the 3-word BIP-39 quiz flips `LockedUnbacked -> Active`**, guaranteeing **`0` unbacked-up sats can ever arrive**.
2. **Zero `NEG-01` Leaks on Closed-Community Zaps:** `LocalCommunity` Zap Requests (`kind: 9734`) MUST NEVER include public relays, MUST carry `NIP-70` `["-"]`, MUST omit private `NIP-29` `["h", ...]` tags, and strip/hide comments on restricted channels (`#program-mothers`, `#merchants`, `#board-private`, `classroom-*`) when hitting external LNURL servers.
3. **Cryptographically Verified Client-Relayed `kind: 9735` + Restricted-Channel ACL Inheritance:** External LNURL servers (the permanent Kijiji platform domain or Mode B Breez-managed community custom domains) are never granted `NIP-42` membership on a closed Community Relay. Instead, signed `kind: 9735` Zap Receipts are surfaced via `breez-sdk-spark` payment details (and/or `LUD-21` verify) and relayed over an admitted member's authenticated `NIP-42` WebSocket (`Path 1`, working identically for **both** Permanent Kijiji Addresses and optional Community Aliases!), or published directly by a Mode A self-hosted community LNURL `zap_receipt_publisher_pubkey` (`Path 2` when the recipient activates a Mode A Community Alias). The relay enforces a **7-point cryptographic `kind: 9735` verifier** (BIP-340 sig on `9735` + `9734`, exact server-pinned `lnurl_nostr_pubkey` binding for the recipient's active address class, BOLT11 `description_hash == sha256(9734)`, exact `amount_msat`, unique `payment_hash`, and **target `channel_scope` inheritance** so `#program-mothers` zaps NEVER leak to unauthorized `neighbor`s!).
4. **Dual Independent Spark Identities for Personal vs. Shop (`D5` + Decision A1):** Personal (`user_seed`/`user_npub`) and Shop (`shop_seed`/`shop_npub`) run as **two distinct cryptographic Spark identities**, natively bypassing Breez's 1-address-per-Spark-identity-per-domain constraint so `grace@<platform-domain>` and `mamagrace@<platform-domain>` (as well as optional Community Aliases `grace@community-a.example` and `mamagrace@community-a.example`) coexist cleanly on the exact same domain. Switching a Verified Shop's active `lud16` between its Permanent Kijiji Address, an optional Community Alias, or BYO is **Owner-only**, gated by the independent `shop_vault` Spend PIN, and triggers the mandatory **72-hour customer safety notice** (`payoutTargetChangedRecently` / `MERCHANT_PAYOUT_TARGET_CHANGED_WARN_HOURS = 72`, strictly via `ClockPort`, `SEC-P4S5-05`).
5. **Lifetime Portability, Dual-Active Optional Community Aliases & Automatic Safe Fallback:** The Permanent Kijiji Address never changes on visits (`tourist`), permanent community moves, or community shutdowns. Claiming an optional Community Alias (`@community-a.example`) binds a second domain to the exact same Spark wallet so **both** addresses remain active simultaneously with zero fund loss. If a member chose a Community Alias as their active visible address and later permanently moves away from that community, is revoked, or the alias domain becomes unreachable/decommissioned, `AppRuntime` **automatically restores** their Permanent Kijiji Address as the active `kind: 0` `lud16` with one calm user notification. Any member may override with a BYO HTTPS `lud16` or `NIP-44`-only `NIP-47` NWC wallet.
6. **Zero Roster Enumeration, Anti-Impersonation & Neutral Platform Hygiene (`SEC-P4S5-07`, `SEC-P4S5-08`, `NEG-19`):** `expose_public_nip05` defaults to `false`; even when opted in, `GET /.well-known/nostr.json` resolves **only `status == 'active'` non-banned members** on exact `?name=<handle>` and returns uniform `200 {"names":{}}` otherwise (zero member roster dump). Strict ASCII handle normalization + `handle_skeleton` & `confusable_skeleton` (`0->o, 1->l, i->l, 3->e, 5->s, 4->a`) uniqueness + reserved handle denylist defeat squatting and spoofing. Verified Merchant/Steward badges come strictly from the `NIP-43` roster. Neutral Kijiji runtime code and manifests carry zero hardcoded pilot community strings (`NEG-19`).
7. **Zero New Unapproved Crates & Pillar R3.3 Redaction Safety:** Compiles `100%` offline with zero new Cargo or Dart dependencies. Because `crates/core-redaction` classifies `user@domain` strings as `RedactionClass::MemberPersonalPii`, **raw `lud16`/`nip05` handles MUST NEVER enter telemetry logs** (`TELEMETRY_REDACTION_HALT` invariant).

---

## 1. Wallet-Bound Lightning Address (`lud16`) Architecture & Onboarding Lifecycle

### 1.1 Permanent Kijiji Platform Default + Optional Community LNURL Alias Modes

Kijiji separates a member's **lifetime portable platform identity** from any **optional community-hosted custom domain**:

- **Always-Default Permanent Kijiji Address (`DEFAULT_PLATFORM_LNURL_DOMAIN`):** Upon backup activation (`LockedUnbacked -> Active`), every Personal profile (and every Verified Shop profile on its separate Shop Spark vault) **ALWAYS** provisions `<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>` first as its **active visible default** (`lud16` / `nip05`). In Rust (`crates/core-types/src/constants.rs`), this canonical constant is currently named `DEFAULT_FALLBACK_LNURL_DOMAIN` (interim `rindingvijk.com` per `ADR-0006` §4.1 pending final `<PENDING_FINAL_KIJIJI_DOMAIN>` lock). It never expires and follows the member across community visits, moves, or community shutdowns.
- **Optional Community Custom-Domain Alias Modes (Advertised in `NIP-11`):** Every Community Relay advertises its optional LNURL capability inside its public `NIP-11` (`CircularEconomyNip11V1`) document. Clients read this once at discovery/admission to determine whether an optional **Community Alias** is available to claim (never to override the Permanent Kijiji Address automatically):

| Mode ID | `CommunityLnurlMode` Enum | How Community Operators Deploy It | Member Address Behavior (Personal & Shop) | `kind: 9735` Relay Path | Zero-Cost BYOR Fit? |
|---|---|---|---|---|---|
| **Platform Default** *(Always Active First)* | `shared_fallback_domain` (Platform Domain) | Built into Kijiji via `DEFAULT_PLATFORM_LNURL_DOMAIN` (`DEFAULT_FALLBACK_LNURL_DOMAIN`: interim `rindingvijk.com` -> final `<PENDING_FINAL_KIJIJI_DOMAIN>`). | **Always provisioned first on backup activation** (`grace@<platform-domain>`, `mamagrace@<platform-domain>`). Default active visible address for life. | **Path 1 Client-Relayed** (`breez-sdk-spark` payment details + `LUD-21` verify) over member's `NIP-42` WS. | Yes (`$0` community domain cost; lifetime portability) |
| **Optional Alias — Mode A** | `self_hosted_community_lnurl` | Community optionally self-hosts the open-source Breez LNURL server (or embedded proxy) on its own domain (`community-a.example`) and registers its dedicated non-human `zap_receipt_publisher_pubkey` in `RelayServerConfig`. | Member MAY optionally claim **Community Alias** `grace@community-a.example` on the exact same Spark wallet (both addresses stay live) and explicitly set it as active visible default. | When alias active: **Path 2 Instant Direct Publish** by allowlisted `zap_receipt_publisher_pubkey` (+ Path 1 fallback). Platform address remains live via Path 1. | Yes (`$5–$10/mo` VPS / Start9 / Umbrel) |
| **Optional Alias — Mode B** | `breez_managed_custom_domain` | Community optionally owns a domain (`community-a.example`), registers it with Breez, and configures DNS CNAME (`pay.community-a.example -> breez.tips`) OR Caddy reverse-proxy for `/.well-known/lnurlp/*`, `/lnurlp/*`, `/lnurlpay/*` while `relay-server` keeps `/` (`NIP-11` + WS), `/api/v1/handles/*`, and `/.well-known/nostr.json`. | Member MAY optionally claim **Community Alias** `grace@community-a.example` (or `@pay.community-a.example`) on the exact same Spark wallet (both addresses stay live) and explicitly set it as active visible default. | **Path 1 Client-Relayed** (`breez-sdk-spark` payment details + `LUD-21` verify) over member's `NIP-42` WS. | Yes (zero LNURL server ops; domain cost only) |
| **Platform-Only — Mode C** | `shared_fallback_domain` | Community has no custom domain (or is a Managed Relay-in-a-Box subdomain). | Uses the **Permanent Kijiji Address** directly; no Community Alias option shown. | **Path 1 Client-Relayed** over member's `NIP-42` WS. | Yes (`$0` domain cost; instant onboarding) |

> **Canonical Address Resolution & Fallback Rules (Batch 1 Amendment — `SEC-P4S5-03`):**
> 1. **Primary Provisioning Rule (`default_platform_lnurl_domain`):** Backup activation (`LockedUnbacked -> Active`) ALWAYS targets `(CommunityLnurlMode::SharedFallbackDomain, DEFAULT_PLATFORM_LNURL_DOMAIN)` (`DEFAULT_FALLBACK_LNURL_DOMAIN`) first for both `ProfileSlot::Personal` and `ProfileSlot::Shop`, publishing `<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>` as the initial active visible `lud16`.
> 2. **Optional Community Alias Discovery (`resolve_optional_community_alias_domain`):** If `nip11.circular_economy_profile.lnurl_profile` is `Some(p)` with `p.mode != SharedFallbackDomain` and `p.lnurl_domain` is a valid public FQDN (no `localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.home`, IPv4/IPv6 literals, uppercase, or `xn--` Punycode IDN labels), the client exposes `(p.mode, p.lnurl_domain)` strictly as an **opt-in Community Alias** in Settings -> Profiles (existing helper `resolve_effective_lnurl_domain` in `handles_and_profiles.rs` is updated/refactored in Batch 1 so it never auto-overrides the Permanent Kijiji Address on onboarding).
> 3. **Explicit Active Default Choice & Dual-Active Binding:** Because the platform domain and a community custom domain are distinct domains, claiming a Community Alias keeps **both** addresses active simultaneously on the exact same Spark wallet with zero fund loss. The member explicitly chooses in Settings -> Profiles which claimed address (`Permanent Kijiji Address` [default], `Community Alias (via <Community>)`, or `Custom Address (BYO)`) is published in-app and in `kind: 0` (`lud16` / `nip05`).
> 4. **Automatic Safe Fallback:** If a member selected `@community-a.example` as their active visible default and later permanently moves away from Community A, is revoked/banned from Community A, or `community-a.example` becomes unreachable/decommissioned, `AppRuntime` **automatically restores** their Permanent Kijiji Address (`<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>`) as their active `kind: 0` `lud16` and surfaces **one calm user notification** — ensuring zero silently broken payment addresses.

### 1.2 `NIP-11` Extension (`CommunityLnurlProfileV1`) — Preserving the 7-Field Directory Card

Per `PHASE_2_INTEGRATION_CONTRACTS.md` §0.2.1 and `crates/core-types/src/models.rs`, `DirectoryCard7Fields` remains **immutable at its exact 7 non-PII fields** (`#[serde(deny_unknown_fields)]`). Optional Community Alias LNURL configuration is added strictly as an optional sibling block inside `CircularEconomyProfileV1`:

```json
{
  "circular_economy_profile": {
    "version": "1.0",
    "relay_auth_mode": "closed_nip42_req_event",
    "nip42_max_skew_seconds": 300,
    "admission_modes": ["invite_qr", "wot_vouch", "probation_lobby"],
    "blossom_url": "https://media.community-a.example",
    "blossom_private_class": "hybrid_b1_b2",
    "steward_report_delivery": "multi_steward_fanout_nip59",
    "directory_card": { "...": "EXACT 7 NON-PII FIELDS UNCHANGED" },
    "board_policy_summary": { "...": "DECISION A5 CAPS UNCHANGED" },
    "lnurl_profile": {
      "mode": "breez_managed_custom_domain",
      "lnurl_domain": "community-a.example",
      "nip05_domain": "community-a.example",
      "authoritative_lnurl_nostr_pubkey": "<64-char-lower-hex-pinned-community-lnurl-signer-pubkey>",
      "zap_receipt_publisher_pubkey": null,
      "expose_public_nip05": false,
      "allow_custom_byo_lud16": true
    }
  }
}
```

- **Backward Compatibility:** `#[serde(default)] pub lnurl_profile: Option<CommunityLnurlProfileV1>` allows existing v1.0 relays that omit `lnurl_profile` to continue passing `validate_nip11_compliance` and cleanly operate in Mode C (Permanent Kijiji Address only; no Community Alias offered).
- **Fail-Closed Validation (`validate_nip11_compliance` — `SEC-P4S5-01`, `SEC-P4S5-02`, `SEC-P4S5-03`, `SEC-P4S5-07`):**
  - Rejects invalid, non-public, or `xn--` Punycode `lnurl_domain` / `nip05_domain` (`RELAY_NIP11_NON_COMPLIANT`).
  - Rejects `mode == SelfHostedCommunityLnurl` without a valid `lnurl_domain` (`RELAY_NIP11_NON_COMPLIANT`).
  - **Authoritative LNURL Signer Pinning Across Platform Default & Optional Community Aliases (`SEC-P4S5-02`):** `RelayServerConfig` MUST pin the canonical 64-char lowercase hex authoritative LNURL signer pubkey for the **Permanent Kijiji Platform domain** (`platform_lnurl_nostr_pubkey`) AND, when advertising Mode A or Mode B custom-domain aliases, pin the community domain's `authoritative_lnurl_nostr_pubkey` in `RelayServerConfig` / `NIP-11` (neither pubkey may equal `owner_pubkey_hex64` or any human member pubkey). Client-supplied `lnurl_nostr_pubkey` overrides on either the Permanent Kijiji Address or an optional Community Alias are **unconditionally forbidden**.
  - Rejects malformed `zap_receipt_publisher_pubkey` (canonical 64-char lowercase hex when `Some`, Mode A only, and MUST NOT collide with `owner_pubkey_hex64` or any human `community_members` pubkey — `SEC-P4S5-01`).
  - `expose_public_nip05` defaults to **`false`** (high-privacy opt-in toggle — `SEC-P4S5-07`): when `false`, unauthenticated `GET /.well-known/nostr.json` ALWAYS returns `200 OK {"names":{}}`.
  - Rejects any GPS/PII fields via `#[serde(deny_unknown_fields)]`.

### 1.3 Onboarding State Machine & Decision A2 Hard Backup Gate Interaction

Decision A2 (`WALLET_ACTIVATION_BACKUP_REQUIRED = true`, `NEG-09`) strictly forbids activating Receive QRs, BOLT11 invoices, or **LNURL-Pay offline receive** before the 12-word BIP-39 + 3-word verification quiz completes. To keep onboarding frictionless for users who tap *"Explore community first"* **without** allowing unbacked sats OR exposing their chosen username to squatters, `LightningAddressState` follows a deterministic 4-state machine (applied independently to both `ProfileSlot::Personal` and `ProfileSlot::Shop`):

```mermaid
stateDiagram-v2
    [*] --> Unclaimed: NIP-43 Community Admitted
    Unclaimed --> ReservedPendingBackup: Pick handle while LockedUnbacked
    Unclaimed --> ActiveSparkBound: Pick handle while Wallet Active (Provisions Permanent Kijiji Address First)
    ReservedPendingBackup --> ActiveSparkBound: 3-Word BIP-39 Quiz Passed (Provisions Permanent Kijiji Address First)
    ReservedPendingBackup --> Unclaimed: 7-Day Reservation TTL Expired
    ActiveSparkBound --> ActiveSparkBound: Opt-In Community Alias / Active Default Switch / Safe Auto-Fallback / Rename
    ActiveSparkBound --> ActiveByoOverride: User Sets Verified BYO lud16 or NWC
    ActiveByoOverride --> ActiveSparkBound: Revert to Permanent Kijiji Address or Community Alias
```

**State Transition Guarantees (`SEC-P4S5-04`, `SEC-P4S5-07`):**
1. **`Unclaimed -> ReservedPendingBackup` (Decision A2 Explore Mode):**
   - Validates handle via `normalize_and_validate_handle` (`3..=32` chars, ASCII `a-z0-9._-`, denylist, `confusable_skeleton` collision check).
   - Atomically evicts any expired `reserved_pending_backup` row (`reserved_until_unix <= clock.now_unix()`) inside the claim transaction, then reserves `(handle_normalized, handle_skeleton, pubkey_hex64, profile_slot)` in `community_handles` (`UNIQUE (pubkey_hex64, profile_slot)`) with `status = 'reserved_pending_backup'` and `reserved_until_unix = now + 7 days`.
   - **CRITICAL:** Does **NOT** call `WalletPaymentPort::register_lightning_address` (`WALLET_BACKUP_REQUIRED` enforced), BOTH Mode A `/.well-known/lnurlp/{handle}` (`404`) AND `/.well-known/nostr.json?name=<handle>` (`200 {"names":{}}`) exclude `reserved_pending_backup` rows (`SEC-P4S5-07`), and `kind: 0` publishes **`lud16: null`**.
2. **`ReservedPendingBackup -> ActiveSparkBound` (Atomic Post-Quiz Activation — Permanent Kijiji Address Always First):**
   - The moment `complete_backup_quiz` (or `complete_shop_backup_quiz` for Verified Shop) transitions `WalletBackupState::LockedUnbacked -> Active`, `AppRuntime` automatically executes against **`DEFAULT_PLATFORM_LNURL_DOMAIN`** (`DEFAULT_FALLBACK_LNURL_DOMAIN`):
     1. `WalletPaymentPort::check_lightning_address_available(handle, DEFAULT_PLATFORM_LNURL_DOMAIN)` -> `register_lightning_address(handle, DEFAULT_PLATFORM_LNURL_DOMAIN, display_name)`.
     2. Verifies returned `lnurl_pay_url` passes Tier-1 SSRF checks (`https://`-only, port 443, public FQDN — `SEC-P4S5-03`) and verifies `info.nostr_pubkey` matches the server-pinned platform `lnurl_nostr_pubkey` (`SEC-P4S5-02`).
     3. Promotes `community_handles.status` to `'active'` via authenticated `PUT /api/v1/handles/{slot}` (`SEC-P4S5-09`; server pins `lnurl_nostr_pubkey` strictly from `RelayServerConfig`, never from client input!).
     4. Publishes updated `kind: 0` with `lud16: "<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>"` as the **active visible default**.
   - On the default 60-second onboarding path (backup quiz completed upfront), the member transitions directly `Unclaimed -> ActiveSparkBound` on their Permanent Kijiji Address with zero extra steps.
3. **Optional Community Alias Activation & Automatic Safe Fallback (`ActiveSparkBound -> ActiveSparkBound`):**
   - Only *after* the Permanent Kijiji Address is active, if the active community's `NIP-11` advertises Mode A or Mode B custom-domain LNURL, the member MAY optionally claim `<handle>@<community-domain>` on the exact same Spark wallet (separate domain -> Permanent Kijiji Address stays 100% live!) and explicitly select in Settings -> Profiles whether the Permanent Kijiji Address or the Community Alias is their active visible `kind: 0` `lud16` / `nip05`.
   - For **Verified Shops**, switching active visible `lud16` between Permanent Kijiji Address, Community Alias, or BYO strictly requires `shop_vault` Spend PIN and triggers the mandatory 72-hour customer safety notice (`payoutTargetChangedRecently`, `SEC-P4S5-05`).
   - If an active Community Alias becomes invalid (member permanently moves away from that community, is revoked/banned from that community, or the community domain becomes unreachable/decommissioned), `AppRuntime` automatically restores the Permanent Kijiji Address as the active `kind: 0` `lud16` and surfaces one calm notification.
4. **Decision A2 Gate Across BYO & Transfer Seams (`SEC-P4S5-04`):** `require_wallet_backup_active` (`WALLET_BACKUP_REQUIRED`) is unconditionally enforced on **`SetCustomByoLightningAddress`**, **`authorize_lightning_address_transfer`**, and **`claim_lightning_address_transfer`** — zero payout targets or transfer tokens can be set or claimed on an unbacked wallet!
5. **Collision Race Fallback:** If the reserved handle happens to be taken globally on `<DEFAULT_PLATFORM_LNURL_DOMAIN>` between check and register (because the platform domain is shared globally across all Kijiji communities), `AppRuntime` deterministically proposes 3 clean suffixes (`grace.north`, `grace21`, `grace_east`) inside the sheet without breaking backup activation.

### 1.4 Live `breez-sdk-spark` API Mapping Behind `WalletPaymentPort`

Strict `ADR-0003` §4.1 #1 port isolation (`QA-P3-01`) applies: **zero UI, `CoreProtocolEngine`, or relay modules may import `breez_sdk_spark`**. All live SDK operations live exclusively behind `WalletPaymentPort` inside `crates/adapter-wallet-spark`, supporting simultaneous bindings on distinct domains (Permanent Kijiji Platform domain + optional Community Alias domain) per Spark identity:

| `WalletPaymentPort` Method (Tier-1 Trait) | Live `breez-sdk-spark` Mapping (Production Adapter) | Offline Deterministic Implementation (`SparkWalletAdapter` / `test-doubles`, Slice 5) |
|---|---|---|
| `check_lightning_address_available(username, domain)` | `sdk.check_lightning_address_available(CheckLightningAddressRequest { username })` (SDK configured with `config.lnurl_domain = Some(domain)`) | In-memory deterministic `BTreeMap<(domain, handle), Owner>` registry + `normalize_and_validate_handle` |
| `register_lightning_address(username, domain, description, now)` | `sdk.register_lightning_address(RegisterLightningAddressRequest { username, description })` -> `LightningAddressInfo` | Validates Decision A2 + handle grammar, registers 1-per-identity-per-domain (replacing prior handle on *same* domain only!), returns deterministic `LightningAddressInfo` with real BIP-340 `nostr_pubkey` |
| `current_lightning_address(domain)` | `sdk.get_lightning_address()` + `SdkEvent::LightningAddressChanged` listener | Returns current bound `LightningAddressInfo` for `domain` |
| `authorize_lightning_address_transfer(domain, now)` / `claim_lightning_address_transfer(domain, code, now)` | `sdk.authorize_lightning_address_transfer(...)` / `sdk.claim_lightning_address_transfer(...)` | Deterministic 128-bit CSPRNG `xfer_<32hex>` transfer code (`EntropyPort`, Decision A2 + Spend-PIN gated in `AppRuntime`, 300s TTL via `ClockPort`) |
| `execute_nip57_zap(idem_key, lud16, signed_9734_json, expected_lnurl_pk, sats, auth, now)` | Hardened SSRF-safe LUD-16 `GET /.well-known/lnurlp/<user>` (`SEC-P4S5-03`) -> pre-pay checks (`allowsNostr == true`, `nostrPubkey == expected_lnurl_pk`, `minSendable <= msat <= maxSendable`) -> callback -> verify BOLT11 Bech32 checksum + mainnet + exact `amount_msat` + `description_hash == sha256(9734)` + unexpired via `ClockPort` -> `sdk.prepare_send_payment` + `sdk.send_payment` -> `LUD-21` verify poll | Validates `https://` LUD-16 + pre-pay bounds, computes real Bech32 mainnet BOLT11 with `description_hash == SHA256(9734)`, settles via `SparkSettlementMode` (`Immediate` / `PendingThenSettle` / `PendingThenFail`), signs a real BIP-340 `kind: 9735` receipt offline! |
| `drain_received_zap_receipts()` | Reads `SdkEvent::PaymentSucceeded` -> `PaymentDetails::Lightning { lnurl_receive_metadata: Some(meta) }` extracting `meta.nostr_zap_receipt` (`kind: 9735`) & `meta.nostr_zap_request` (`kind: 9734`) | Drains queued incoming signed `kind: 9735` receipts from the deterministic offline wallet buffer so offline-recipient relay tests run deterministically with `0` network calls! |

> **Tier-1 Outbound HTTP SSRF Guard for LNURL, `LUD-21` & `NIP-05` (`SEC-P4S5-03`):**
> Every outbound HTTP client resolving `/.well-known/lnurlp/<user>`, LNURL `callback`, `LUD-21` `verify`, or `/.well-known/nostr.json` (both client-side AND optional server-side BYO verification) MUST enforce strict **parity with `crates/adapter-push-allowlist/src/lib.rs`**:
> - `https://`-only, port **`443`** only, zero `@` embedded credentials, zero `\`, whitespace, control chars, or `#` fragments.
> - **`max_redirects = 0`** (`3xx` hard-rejected fail-closed).
> - **Post-DNS global-unicast IP check** (`validate_resolved_dial_ips`: blocking RFC1918, loopback, link-local, `169.254.169.254`, CGNAT `100.64/10`, IPv6 ULA `fc00::/7`, IPv4-mapped/compatible, NAT64, 6to4, Teredo, multicast, doc blocks) **pinning the validated `SocketAddr` directly to the TLS dialer** (eliminating TOCTOU DNS rebinding!).
> - Strict TLS certificate + SNI hostname verification, **`<= 32 KiB`** response body cap, and **`<= 5 s`** request timeout.
> - Hostname denylist blocking `.localhost`, `.local`, `.internal`, **`.arpa`, `.lan`, `.home`**, raw IP literals, and **`xn--` Punycode IDN labels** on community/LNURL domains.

> **FOSS Build & `config.apiKey` Hygiene (`CR-P3-07`):** Live `breez-sdk-spark` `config.apiKey` is NEVER committed to Git. Reproducible F-Droid / FOSS builds compiled without a pre-injected API key degrade cleanly to `ActiveByoOverride` (BYO `lud16` + `NIP-44`-only `NIP-47` NWC) with zero compilation or runtime breakage.

---

## 2. Deep Dive: Eliminating All 5 Conflicts with Nostr Zaps (`NIP-57`)

### 2.1 Conflict A: Closed `NIP-42` Community Relay vs. External LNURL Server & `NEG-01` Scope Firewall

#### The Root Conflict
In standard public NIP-57, the recipient's LNURL server signs `kind: 9735` and opens WebSockets directly to every relay listed in `9734`'s `["relays", ...]` tag. Inside a closed `NIP-42` / `NIP-70` community, naive NIP-57 fails in **four catastrophic ways**:
1. **Auth Rejection:** External LNURL servers (the permanent Kijiji platform domain `<DEFAULT_PLATFORM_LNURL_DOMAIN>` or Mode B `breez.tips`) are NOT admitted `NIP-43` community members -> `wss://<community-host>` rejects them with `RELAY_MEMBERSHIP_DENIED` -> Zap counters stay at `0`.
2. **`NEG-01` Public Data Leak:** Placing any public relay in `9734`'s `relays` tag causes the external LNURL server to broadcast a `kind: 9735` referencing a private `NIP-70` post's `event_id`, member `npub`, amount, and zap note to public Nostr relays (`RELAY_SCOPE_LEAK_BLOCKED` breach!).
3. **Relay `ev.pubkey != authed_pk` Rejection & `NIP-70` Signature Tension:** In `services/relay-server/src/ws_transport/mod.rs`, regular `EVENT` writes enforce `ev.pubkey == authed_pk` AND outer `["-"]` tag. A standard Breez-signed `kind: 9735` has `ev.pubkey == breez_lnurl_nostr_pubkey` (`!= authed_pk`) and omits `["-"]` on the outer `9735` (adding `["-"]` post-signature would break the BIP-340 signature!).
4. **Restricted Channel ACL Leakage (`NEG-13`):** An externally signed `kind: 9735` carries `["e", target_post_id]` without an outer `["h", "program-mothers"]` tag. If the relay does not bind `9735` to its target event's `channel_scope`, a `neighbor` issuing `REQ {"kinds": [9735]}` would see zaps targeting `#program-mothers` or `#board-private`!

#### The Architectural Solution: Dual-Scope Zap Rules + Dual-Path Verified Delivery (Platform Default & Community Alias Parity)

Both **Permanent Kijiji Addresses** (`<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>`) and optional **Community Aliases** (`<handle>@<community-domain>`) work seamlessly with closed-community `NIP-57` Zaps:
- **Permanent Kijiji Address & Mode B Community Alias:** Execute end-to-end via **Path 1 (Client-Relayed over `NIP-42`)** — the external LNURL server's attempt to push to the closed community relay is cleanly rejected by `NIP-42` (zero public relays leaked), while the signed `kind: 9735` receipt surfaced in the recipient's Spark `PaymentDetails` (or sender's `LUD-21` verify) is relayed over an admitted member's authenticated `NIP-42` WebSocket and accepted by the 7-point verifier.
- **Mode A Self-Hosted Community Alias (when opted in and active):** Unlocks **Path 2 (Instant Direct Publish)** by the relay's allowlisted `zap_receipt_publisher_pubkey` (plus Path 1 fallback), while the member's Permanent Kijiji Address remains simultaneously live via Path 1.

| Zap Context | `kind: 9734` `relays` Tag | `kind: 9734` `["-"]` (`NIP-70`) | `kind: 9734` Comment Policy | `kind: 9735` Delivery Path |
|---|---|---|---|---|
| **`PublicInternational` Post / Profile** | Recipient's public `NIP-65` relays ONLY (**`0` private community relay URLs** — `RELAY_SCOPE_LEAK_BLOCKED` if violated) | **FORBIDDEN** (public scope) | Standard `<= 140` chars, Zero-GPS checked | Standard NIP-57: LNURL server publishes `9735` to public relays; clients verify sig + `description_hash` locally |
| **`LocalCommunity` Open Channel (`#general`, `#announcements`, `#discounts`) or Local Profile** | **EXACT single 2-element tag `["relays", "<canonical_community_wss_url>"]`** (`t.len() == 2`, ZERO public relays, ZERO `h`/`d`/`cohort` tags) | **MANDATORY `["-"]`** | Mode A self-hosted alias: `<= 140` chars, HTML/BiDi/Zero-GPS checked.<br>Platform domain / Mode B external LNURL: opt-in `<= 140` chars with clear hint *"Comment visible to Lightning provider"*, default `""` | **Path 1 (Client-Relayed)** via recipient's Spark payment details (+ sender `LUD-21` if receipt present) **OR Path 2 (Mode A alias)** direct allowlisted publisher |
| **`LocalCommunity` Restricted Channel (`#program-mothers`, `#merchants`, `#board-private`, `classroom-*`)** | **EXACT single 2-element tag `["relays", "<canonical_community_wss_url>"]`** (`t.len() == 2`, ZERO public relays, ZERO `h`/`d`/`cohort` tags) | **MANDATORY `["-"]`** | **Platform Domain / Mode B External LNURL: HIDDEN IN UI & FORCED EMPTY `""`** (zero private maternal/board context ever leaves device to external LNURL server!).<br>Mode A self-hosted alias: `<= 140` chars, HTML/BiDi/Zero-GPS checked | **Path 1 (Client-Relayed)** or **Path 2 (Mode A alias)**; relay **MUST inherit target event's `channel_scope`** across `REQ`, `live_revocation`, & `sovereign_export`! |

#### Approved Client Zap Interaction Contract (Batch 1 + Slice M2.3)

All client surfaces route Zaps through the identical `SendNip57Zap` runtime command, `NEG-01` scope firewall, SSRF guard (`SEC-P4S5-03`), BOLT11 `description_hash` check, and 7-point verified delivery regardless of whether the recipient's active `lud16` is their Permanent Kijiji Address, an optional Community Alias, or a verified BYO address:

1. **1-Tap on `⚡` (Townsquare Post) — Instant Quick-Zap:**
   - Fires immediately at the user's configurable Quick-Zap default amount (default **`21 sats`**, configurable up to `QUICK_ZAP_MAX_CONFIG_SATS = 5_000`).
   - **Spend PIN Policy:** Zero Spend PIN strictly when `amount_sats <= QUICK_ZAP_CAP_SATS` (`1_000 sats`) AND zero active safety warnings (`payoutTargetChangedRecently == false`). Any amount above the Quick-Zap threshold OR any Shop target with an active `72h` anti-swap notice (`WALLET_PAYOUT_TARGET_RECENTLY_CHANGED`) strictly requires Spend PIN confirmation.
2. **Long-Press on `⚡` (Townsquare Post) OR Tapping `Zap` on a Public Profile (`PublicProfileSheet`) — Compact Zap Sheet:**
   - Opens a compact borderless **Zap Sheet** displaying:
     - Recipient identity summary + active verified `lud16` (with amber 72h caution banner if `payoutTargetChangedRecently` is true on a Verified Shop).
     - Preset amount chips: **`21`** / **`100`** / **`500`** / **custom sats** (LTR-isolated numeric entry, `>= 1 sat`).
     - Optional short zap comment (`<= 140` chars, plain text, HTML/control/BiDi/Zero-GPS checked) — **automatically hidden in the sheet AND forced empty `""` on restricted private channels** (`#program-mothers`, `#merchants`, `#board-private`, `classroom-*`) per `NEG-01`!
     - Identical Quick-Zap threshold vs. Spend PIN & Decision A2 (`WALLET_BACKUP_REQUIRED`) enforcement.

```mermaid
sequenceDiagram
    autonumber
    participant Sender as Sender App (NIP-42 Member)
    participant Engine as CoreProtocolEngine (Tier-1)
    participant LNURL as LNURL / Spark SSP (Platform Domain or Mode B)
    participant Recip as Recipient App (Spark Wallet)
    participant Relay as Closed Community Relay (NIP-42)

    Sender->>Engine: Build LocalCommunity kind 9734 (NIP-70 dash, community wss only, 0 public relays)
    Engine-->>Sender: Signed kind 9734 (NEG-01 & Zero-GPS verified)
    Sender->>LNURL: GET https://domain/.well-known/lnurlp/handle
    LNURL-->>Sender: callback, allowsNostr=true, nostrPubkey=LNURL_PK
    Sender->>LNURL: GET callback?amount=msat&nostr=urlenc(9734)
    LNURL-->>Sender: pr=lnbc..., verify=https://...
    Sender->>Engine: Verify BOLT11 mainnet, amount, description_hash==sha256(9734), 72h Anti-Swap
    Sender->>LNURL: Pay BOLT11 via Spark Wallet (idempotency_key + Spend PIN / Quick-Zap)
    LNURL-->>Sender: Payment Settled (preimage)
    Note over LNURL,Relay: LNURL tries community wss -> NIP-42 rejects cleanly (0 public relays leaked)
    LNURL-->>Recip: Spark Receive Event (signed kind 9735 & kind 9734 in PaymentDetails)
    Note over Sender,Recip: Or Sender fetches signed kind 9735 via LUD-21 verify when available
    Recip->>Relay: EVENT kind 9735 over Recipient NIP-42 WebSocket
    Relay->>Relay: 7-Point Cryptographic kind 9735 Verifier + Inherit Target channel_scope
    Relay-->>Recip: OK 9735_id true (idempotent on event.id & payment_hash)
    Relay-->>Sender: Broadcast kind 9735 ONLY to members authorized for inherited channel_scope
```

#### Strict 7-Point Cryptographic `kind: 9735` Verification Contract (Relay + Client Defense-in-Depth — `SEC-P4S5-01`, `SEC-P4S5-02`, `SEC-P4S5-08`)

Whenever `services/relay-server` receives an `EVENT` with `kind == 9735` (via Path 1 client-relay OR Path 2 Mode A `zap_receipt_publisher_pubkey`), it bypasses the standard `ev.pubkey == authed_pk` equality check **ONLY** if ALL 7 checks below pass fail-closed (any failure returns a **uniform `OK [id, false, "blocked: WALLET_ZAP_RECEIPT_INVALID"]`** with zero existence/channel oracle):

1. **Outer `kind: 9735` BIP-340 Integrity & Tag Hygiene (`SEC-P4S5-01`):**
   - Canonical lowercase hex `id`/`pubkey`/`sig`, `SHA-256` event ID match, and valid BIP-340 Schnorr signature (`verify_nostr_event_signature`).
   - **Exact Tag Cardinality & Zero Channel-Spoofing Tags:** Outer `9735` MUST carry **ZERO** `"h"`, `"d"`, or `"cohort"` tags (`extract_event_channel_scopes(ev).is_empty()`), at most one `"e"` tag (`len <= 1`), at most one `"a"` tag (`len <= 1`), exactly one `"p"` tag (`len == 1`), at most one `"P"` tag (`len <= 1`), exactly one `"bolt11"` tag, exactly one `"description"` tag, and at most one `"preimage"` tag.
2. **Authoritative LNURL Signer Pinning (`SEC-P4S5-02` — Defeats Self-Signed Fake Zaps):**
   - Extract single `["p", recipient_pk]` tag. Resolve the authoritative signer pubkey strictly from server state matching the recipient's active handle domain (NEVER client-supplied untrusted input!):
     - **Permanent Kijiji Platform Address (`<DEFAULT_PLATFORM_LNURL_DOMAIN>`):** Assert `ev.pubkey == RelayServerConfig.platform_lnurl_nostr_pubkey` (pinned in server config for the platform domain; defaults to `authoritative_lnurl_nostr_pubkey` on Mode C relays).
     - **Optional Community Alias (Mode A or Mode B custom domain):** Assert `ev.pubkey == RelayServerConfig.authoritative_lnurl_nostr_pubkey` (pinned in server config / `NIP-11`; in Mode A also matches `zap_receipt_publisher_pubkey`).
     - **`ActiveByoOverride` Handles:** Accepted **ONLY** if the server itself performed SSRF-safe (`SEC-P4S5-03`) HTTPS discovery of `https://<byo-domain>/.well-known/lnurlp/<user>` (`<= 5` server verifications / `24h` per member), confirmed `allowsNostr == true`, confirmed `discovered_pubkey != recipient_pk` AND `discovered_pubkey` does not belong to any admitted member in `community_members`, and pinned `discovered_pubkey` in `community_handles.lnurl_nostr_pubkey`. On nodes where `allow_server_byo_lnurl_verify == false`, unpinned BYO handles remain payable via Lightning but **`kind: 9735` relay verification is disallowed fail-closed (`WALLET_ZAP_RECEIPT_INVALID`)**.
3. **Embedded `kind: 9734` Request Validation & Exact-Length `NEG-01` Scope Proof (`SEC-P4S5-02`, `SEC-P4S5-08`):**
   - Extract the single `["description", raw_9734_json]` tag -> parse as `NostrEventEnvelope` -> assert `req.kind == 9734`, valid BIP-340 Schnorr signature, **ZERO** `"h"`, `"d"`, or `"cohort"` tags on `req`, and `req.content` passes `reject_raw_html_or_script` + control/BiDi/zero-width char ban (`SEC-P4S5-08`).
   - **Closed-Community `NIP-70` & Exact Single-Element `relays` Tag Proof (`SEC-P4S5-02`):**
     - Assert **`req.has_nip70_protected_tag()` (`["-"]`)** is `true`.
     - Assert `req` contains **EXACTLY ONE** `"relays"` tag, of **EXACT LENGTH `2`** (`t.len() == 2`), where `t[1]` normalized equals `canonical_wss_url`! Both `nip57.rs` AND `scope_firewall.rs` MUST iterate **ALL** elements `tag.iter().skip(1)` across **ALL** `"relays"` tags (defeating multi-element smuggling like `["relays", "wss://community-a.example", "wss://relay.damus.io"]`!).
     - **`scope_firewall.rs` Narrow Exception:** `validate_outbound_scope` on `RelayScope::LocalCommunity` permits an outer-`["-"]`-less `kind: 9735` **STRICTLY** when its single `description` tag parses as `kind: 9734` with `has_nip70_protected_tag() == true` AND exact single-element `["relays", canonical_wss_url]`. Any `kind: 9734` or `kind: 9735` carrying `["-"]` or any `known_private_community_relays` URL in any `relays` element is hard-blocked from `PublicRelayPool` (`RELAY_SCOPE_LEAK_BLOCKED`).
   - Assert `req.pubkey` (sender) is an active non-banned community member, and if outer `9735` includes `"P"`, `ev.tag_values("P") == [req.pubkey]`.
4. **Hardened BOLT11 Decoding, `description_hash` & Optional `preimage` Verification (`SEC-P4S5-02`):**
   - Decode the single `["bolt11", raw_bolt11]` tag via pure-Rust Bech32 decoder (`core-protocol-engine::nip57`): enforce **uniform ASCII case** (`is_uniform_ascii_case`), full **Bech32 checksum verification**, mainnet `lnbc` HRP, **exact single occurrence** of tagged field `p` (`payment_hash`, 32 bytes) and tagged field `h` (`description_hash`, 32 bytes — reject duplicate `p`/`h` or missing `h`), and assert **`bolt11.description_hash == Some(SHA256(raw_9734_json.as_bytes()))`**.
   - If outer `9735` carries `["preimage", preimage_hex]`, assert `is_canonical_lower_hex(preimage_hex, 64)` AND **`SHA256(hex::decode(preimage_hex)) == bolt11.payment_hash`**.
5. **Exact Positive Amount Binding:**
   - Assert `bolt11.amount_msat == Some(msat)` with `msat >= 1_000` (`>= 1 sat`). If `req` contains `["amount", req_msat]`, assert `req.tag_values("amount").len() == 1` and exact equality `req_msat == msat` (rejects amountless invoices and spoofed amounts).
6. **Positive Zappable-Kind Allowlist, Bidirectional Tag Match & Mandatory `channel_scope` Propagation (`SEC-P4S5-01` / `NEG-13`):**
   - Assert `ev.tag_values("p") == [recipient_pk]`, `req.tag_values("p") == [recipient_pk]`, `ev.tag_values("e") == req.tag_values("e")`, `ev.tag_values("a") == req.tag_values("a")`, and `recipient_pk` is an active non-banned member.
   - Assert submitting `authed_pk` is EITHER `req.pubkey` (sender), `recipient_pk` (recipient), OR the configured Mode A `zap_receipt_publisher_pubkey`.
   - **Positive Zappable-Kind Allowlist & Deterministic Target Resolution:**
     - If targeting an `e`-tag (`event_id`): resolve exact row in `nostr_events` AND verify `target.kind` is in the **positive zappable-kind allowlist `{0, 1, 11, 1111, 30023, 30402, 31922, 31923}`**, not expired (`expiration_unix IS NULL OR expiration_unix > now`), and NOT tombstoned! Explicitly rejects `1059` (DMs/reports/homework), `13534` (`NIP-43`), `30024` (drafts), `30078` (`NIP-78`), `39000..=39003` (`NIP-29` governance), `9734`, and `9735`.
     - If targeting an `a`-tag (`<kind>:<pubkey>:<d_slug>`): parse exact 3-part coordinate (`kind` in addressable subset `{30023, 30402, 31922, 31923}`, canonical 64-hex `pubkey`, non-empty `d`), resolve latest active non-expired non-tombstoned row matching `(kind, pubkey, d)` in `nostr_events` (reject if absent/expired/tombstoned). If BOTH `e` and `a` are present, both MUST resolve to the same `(kind, pubkey, d)` and matching `channel_scope`.
     - **Tri-Party Channel ACL Enforcement (`SEC-P4S5-01`):** Whenever the target event carries a `channel_scope` (e.g., `program-mothers`, `merchants`, `board-private`, `classroom-*`), **ALL** of `req.pubkey`, `recipient_pk`, AND (unless Mode A publisher) `authed_pk` MUST pass `can_read_channel(target_scope, roles, policy)` (failing with uniform `WALLET_ZAP_RECEIPT_INVALID`), and `nostr_events.channel_scope` is persisted to `target_scope`!
   - **End-to-End `effective_channel_scope` Enforcement Across `ws_transport`, `live_revocation` & `sovereign_export` (`SEC-P4S5-01`):**
     - `REQ` SQL `SELECT` loads `channel_scope` alongside event columns and passes `effective_channel_scope: Option<&str>` into `ParsedReqFilter::matches_event(&ev, effective_channel_scope)` AND `LiveSubscriptionRegistry::send_backfill_frame_if_alive(..., event_opt, effective_channel_scope, frame)`!
     - `LiveSubscriptionRegistry::broadcast_authorized_event(tenant_id, &ev, effective_channel_scope)` evaluates BOTH `can_read_event_for_pubkey` AND `effective_channel_scope.map_or(true, |sc| can_read_channel(sc, roles, policy))` inside the **same unified mutex lock**, and matches `sub.requested_scopes` against extracted tags ∪ `effective_channel_scope`!
     - `sovereign_export.rs` exports and re-imports `nostr_events.channel_scope` (`event_channel_scopes`) instead of recomputing `None` from `extract_event_channel_scopes`, preserving `#program-mothers` / `#board-private` `kind: 9735` isolation across 1-click Sovereign Exit migrations!
7. **Zero-GPS & Single-Receipt-Per-`payment_hash` Anti-Inflation:**
   - Run `enforce_zero_gps_on_event` on BOTH outer `9735` and inner `9734`.
   - Record `bolt11.payment_hash` as `PRIMARY KEY` in `zap_receipt_payments` inside the same DB transaction as `nostr_events` insertion:
     - Re-submitting the identical `ev.id` (e.g., both sender and recipient relay the same receipt) is **idempotent (`OK: true`)**.
     - Submitting a *different* `ev.id` reusing an already-recorded `payment_hash` is **REJECTED (`WALLET_ZAP_RECEIPT_INVALID`)**.

> **Mode A Non-Human Publisher Dedicated Auth Isolation (`SEC-P4S5-01`):**
> `zap_receipt_publisher_pubkey` is authenticated via a **dedicated config-only branch** in `ws_transport/mod.rs` (`WsPeerKind::ModeAZapPublisher`) and MUST **NEVER** be inserted into `community_members` or `LiveSubscriptionRegistry::member_acls`!
> - `startup_preflight.rs` rejects `zap_receipt_publisher_pubkey == owner_pubkey_hex64`, and `upsert_member*` rejects any collision between `zap_receipt_publisher_pubkey` and any human member pubkey.
> - A `WsPeerKind::ModeAZapPublisher` connection **hard-rejects 100% of `REQ` frames** (`CLOSED: restricted: RELAY_CHANNEL_ACL_DENIED`) and **hard-rejects 100% of `EVENT` frames where `ev.kind != 9735`** (`OK false: blocked: RELAY_KIND_UNSUPPORTED`), while routing `kind: 9735` through the exact same 7-point cryptographic verifier above!

---

### 2.2 Conflict B: Personal Wallet vs. Shop Wallet (Bypassing Breez's 1-Address-Per-Identity Limit)

#### Why Breez's 1-Address Constraint Does NOT Break Our Dual-Profile Merchants
Breez's managed LNURL server maps **1 Lightning Address per Spark wallet identity per domain**. Attempting to register both `grace@<platform-domain>` and `mamagrace@<platform-domain>` (or optional aliases `grace@community-a.example` and `mamagrace@community-a.example`) on a *single* Spark wallet would overwrite `grace` with `mamagrace`.

Our architecture (`D5` + Decision A1 in `PHASE_2_INTEGRATION_CONTRACTS.md` §0.1 & `INT-01`) **already mandates strictly separated Personal and Business identities**:

| Identity Slot (`ProfileSlot`) | Wallet Seed Custody (`core-custody`) | Nostr Signing Key (`D5`) | Spark Wallet Instance (`adapter-wallet-spark`) | Permanent Kijiji Address (Always Default) + Optional Community Alias | Decision A2 Backup Gate | Staff Access (`shop_manager` / `cashier_pos`) |
|---|---|---|---|---|---|---|
| **`ProfileSlot::Personal`** | Personal BIP-39 12-word seed #1 | `user_nsec` -> `user_npub` | `personal_wallet` (Spark Identity A) | **Default:** `grace@<platform-domain>`<br>*Optional alias:* `grace@community-a.example` | Required before Personal Receive/Send/LNURL | **ZERO** |
| **`ProfileSlot::Shop`** *(Owner `VerifiedMerchant` only)* | Dedicated Shop Treasury BIP-39 12-word seed #2 | `shop_nsec` -> `shop_npub` | `shop_wallet` (Spark Identity B — **distinct Spark pubkey!**) | **Default:** `mamagrace@<platform-domain>`<br>*Optional alias:* `mamagrace@community-a.example` | Required before Shop Receive/POS/LNURL | **Receive-Only POS** routed to Owner's pinned Shop `lud16`; **ZERO** spend seed, **ZERO** `lud16` edit |

#### Security Invariants for Shop `lud16`, Dual-Vault Spend PIN & Decision A1 Staff (`SEC-P4S5-05`)
1. **Strict Dual-Vault Spend-PIN & Custody Isolation:**
   - `RuntimeSecurityBoundary` holds completely independent `personal_vault: Mutex<Option<SeparatedKeyVault>>` and `shop_vault: Mutex<Option<SeparatedKeyVault>>` instances with **independent Spend PIN sessions, failed-attempt counters, and cooldown timers**.
   - **Personal Spend PIN NEVER authorizes Shop mutations:** Registering/editing/switching Shop active `lud16` (between Permanent Kijiji Address, optional Community Alias, or BYO), transferring Shop addresses, or sending from `shop_wallet` strictly requires an active **`shop_vault`** Spend PIN session (`<= 300s` via `ClockPort`; fails closed with `PinLockedCooldown` even if `personal_vault` is unlocked!).
   - Provisioning enforces `shop_pubkey != personal_pubkey` (`KeystoreUnavailable` on collision), and `ProvisionShopAccount` / `CompleteShopBackupQuiz` fail closed on Web (`is_web_surface == true`) with `KeystoreUnavailable` (`DAG-04`).
   - `lock_and_wipe_session()` and `AppRuntime::drop` zeroize and clear **BOTH** vaults (`personal_vault` + `shop_vault`) AND **BOTH** wallets (`personal_wallet` + `shop_wallet`), poisoned-lock safe!
2. **Owner-Only Relay & Client Mutation Gate (`SEC-P4S5-05`):**
   - Only an active `VerifiedMerchant` (`shop_pubkey`) may claim/mutate `community_handles` with `profile_slot = 'shop'` OR publish a Shop `kind: 0`. Any attempt by `shop_manager` or `cashier_pos` fails closed at BOTH `AppRuntime` AND `services/relay-server` with `MERCHANT_MANAGER_PAYOUT_EDIT_FORBIDDEN` / `MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN`.
3. **Atomic `pinned_payout_target` & Shop `kind: 0` Synchronization (`SEC-P2-004`, `SEC-P4S5-05`):**
   - Whenever a `VerifiedMerchant` activates/switches `shop_lud16` (between Permanent Kijiji Address, Community Alias, or BYO) via `PUT /api/v1/handles/shop` OR publishes a Shop `kind: 0` carrying `lud16`, `services/relay-server` verifies the canonical HTTPS LUD-16 URL (`https://<domain>/.well-known/lnurlp/<handle>`): if `community_members.pinned_payout_target` differs (or is newly updated by the Owner), the relay atomically updates `pinned_payout_target` AND stamps **`payout_target_updated_at_unix = clock.now_unix()`** inside the same DB transaction. Shop `kind: 0` `lud16` MUST stay consistent with `pinned_payout_target` (rejecting mismatched/unpinned swaps!).
4. **72-Hour Anti-Swap Warning + Persistent Customer Local Pinning (`MERCHANT_PAYOUT_TARGET_CHANGED_WARN_HOURS = 72`, `SEC-P4S5-05`):**
   - Customer clients persist `(shop_pubkey -> { canonical_target, first_seen_at_unix, last_seen_at_unix })` inside **`LocalPersistencePort`** across app restarts (strictly via `ClockPort`, `SEC-P3-05` — never relay-supplied time!).
   - Any customer paying a Shop listing, deal, or Shop `PublicProfileSheet` runs `check_merchant_payout_target_change` against BOTH the relay's `pinned_payout_target` / `payout_target_updated_at_unix` AND the customer's locally persisted `last_seen_target`:
     - Presented `lud16` disagrees with Owner's `pinned_payout_target` -> **HARD BLOCK (`WALLET_PAYMENT_TARGET_MISMATCH`)**.
     - `payout_target_updated_at_unix` is within `<= 72h` **OR** `pinned_payout_target` differs from the customer's persisted `last_seen_target` (defeating a compromised relay backdating `payout_target_updated_at_unix`!) -> sets **`payoutTargetChangedRecently == true`** / emits **`WALLET_PAYOUT_TARGET_RECENTLY_CHANGED`**, disables Quick-Zap PIN bypass (`requires_spend_pin == true`), and displays an explicit amber safety banner!

---

### 2.3 Conflict C: Multi-Community Portability, Community Domain Rollout & Automatic Safe Fallback

#### Scenario C1 — Visiting (`Tourist`) or Moving Between Communities (`Community A` & `Community B`)
Because every member's **Permanent Kijiji Address** (`grace@<DEFAULT_PLATFORM_LNURL_DOMAIN>`) is ALWAYS provisioned first on backup activation and active by default (`ADR-0006` §4.2 single-active-community model):
- **Default Lifetime Portability (Zero Breakage):** When Grace visits Community B as a `Tourist` (`ADR-0006` §4.2) or moves permanently to Community B, `AppRuntime` detects her Personal Spark wallet already holds `grace@<DEFAULT_PLATFORM_LNURL_DOMAIN>` and **reuses it idempotently** without re-registering (zero replacement, zero collision, zero broken printed QRs or international profiles!). If `grace` is already taken by another user on Community B's local `nip05` namespace, her `lud16: "grace@<DEFAULT_PLATFORM_LNURL_DOMAIN>"` stays cleanly decoupled from Community B's local `display_name`.
- **Optional Community Aliases Across Distinct Domains:** Because Breez's 1-address-per-identity limit is scoped **per domain**, if Community A offers `@community-a.example` and Grace later moves to Community B which offers `@community-b.example`, her single Personal Spark wallet can hold her Permanent Kijiji Address (`grace@<DEFAULT_PLATFORM_LNURL_DOMAIN>`) AND an optional Community Alias simultaneously — all settling seamlessly into the exact same Spark balance!
- **Automatic Safe Fallback on Permanent Leave, Revocation, or Alias Domain Unavailability:**
  - If Grace previously opted into `@community-a.example` as her **active visible default** and later:
    1. Permanently moves away from Community A (`membership_state = 'dormant'` or leaves Community A),
    2. Is revoked/banned from Community A, **OR**
    3. `community-a.example` becomes unreachable or decommissioned (`NIP-11` withdraws custom LNURL / repeated LUD-16 unavailability),
  - `AppRuntime` **automatically restores** her Permanent Kijiji Address (`grace@<DEFAULT_PLATFORM_LNURL_DOMAIN>`) as her active visible `kind: 0` `lud16` and surfaces **one calm user notification** (e.g., *"Active Lightning Address restored to your Permanent Kijiji Address — your wallet and funds are unaffected"*), guaranteeing zero silently broken payment addresses!
  - *(For a Verified Shop undergoing automatic fallback after community move/decommission, Shop continuity is preserved via the Shop's Permanent Kijiji Address while still honoring `SEC-P4S5-05` transparency rules for any active `lud16` transition.)*
- **Handle Rename Sync (`SdkEvent::LightningAddressChanged`):** If the user intentionally renames their handle on their active address domain, `AppRuntime` reacts to `LightningAddressChanged` by atomically republishing updated `kind: 0` on their active community (and `PublicInternational` if opted in).

#### Scenario C2 — Community Adopts a Custom Domain Later (Optional Community Alias, Zero Forced Switch)
Suppose Community A launches in Mode C (Permanent Kijiji Address only) and 6 months later acquires `community-a.example` (Mode A or Mode B):
1. **Zero Fund Loss & Zero Forced Migration by Construction:** Sats live strictly inside each member's self-custodial Spark wallet (BIP-39 seed), NEVER inside any LNURL domain. Existing members continue using their Permanent Kijiji Address seamlessly with zero disruption.
2. **Opt-In Community Alias with Dual-Active Overlap:**
   - Community Owner updates `NIP-11` (`lnurl_profile.lnurl_domain = "community-a.example"`).
   - In Settings -> Profiles, `AppRuntime` surfaces a calm optional tile: *"Community Alias (via Community A) available — Claim `grace@community-a.example`"*.
   - Because `community-a.example` and `<DEFAULT_PLATFORM_LNURL_DOMAIN>` are **separate domains**, claiming `grace@community-a.example` **keeps `grace@<DEFAULT_PLATFORM_LNURL_DOMAIN>` 100% live** on the exact same Spark wallet! Old printed QR stickers, bookmarks, and Public International profiles continue settling directly to Grace's Spark wallet indefinitely.
   - The member explicitly decides whether to keep their Permanent Kijiji Address as their active visible `kind: 0` default or switch their active visible default to the Community Alias (reversible in 1 tap).
   - For **Verified Shops**, switching active `lud16` from the Permanent Kijiji Shop Address to the Community Alias (or back, or to BYO) strictly requires the independent **`shop_vault` Spend PIN** and triggers the standard **72-hour customer safety notice** (`payoutTargetChangedRecently` / `MERCHANT_PAYOUT_TARGET_CHANGED_WARN_HOURS = 72`, defense-in-depth, zero bypasses!).
3. **Seed Rotation / Wallet Migration (`Transfer` API — `SEC-P4S5-04`, `SEC-P4S5-05`):** If a member creates a brand-new Spark wallet seed and wants to keep their Permanent Kijiji Address or Community Alias, `WalletPaymentPort::authorize_lightning_address_transfer` (old wallet, **Decision A2 + slot-scoped Spend-PIN gated**, `xfer_<32hex>` token) + `claim_lightning_address_transfer` (new wallet, **Decision A2 gated**) migrates the handle cleanly without losing the username.
4. **Zero Vendor Lock-In (BYO `lud16` / `NIP-47` NWC Escape Hatch — `SEC-P4S5-02`, `SEC-P4S5-03`, `SEC-P4S5-04`):**
   - Settings -> Profiles -> Lightning Address always offers **"Custom Address (BYO)"** (`allow_custom_byo_lud16 = true`), gated by **Decision A2 `require_wallet_backup_active`** (`WALLET_BACKUP_REQUIRED`) and (for Shop) **independent `shop_vault` Spend PIN** + 72h customer safety notice.
   - Validates SSRF-hardened HTTPS LUD-16 discovery (`/.well-known/lnurlp/<user>`, `SEC-P4S5-03`), checks `allowsNostr` (warning if `false` that Zaps fall back to standard Lightning tips), and pins `nostrPubkey` for `kind: 9735` relay verification **STRICTLY via server-side SSRF-safe HTTPS verification** (`<= 5 / 24h`, rejecting `nostrPubkey == recipient_pk` or any member pubkey; on nodes disabling server-side BYO verify, unpinned BYO handles remain payable via Lightning while `kind: 9735` relay verification fails closed per `SEC-P4S5-02`). Supports `NIP-44`-only `NIP-47` NWC (`NIP-04` hard-rejected with `RELAY_NIP04_FORBIDDEN`).

---

### 2.4 Conflict D: Username Squatting, Impersonation & Strict Validation

All handle validation executes inside a single Tier-1 zero-I/O Rust module (`crates/core-protocol-engine::handles_and_profiles`) shared identically across Flutter FFI (`app-runtime`) and `services/relay-server`:

#### 1. Canonical Registration Handle Grammar (`normalize_and_validate_handle`)
- **Normalization:** Trim + lowercase ASCII; **any non-ASCII byte (`> 0x7F`) is hard-rejected** (`HANDLE_FORMAT_INVALID`) to eliminate Cyrillic/Greek Unicode homoglyph impersonation (e.g., `mаmаgrace` using Cyrillic `а`).
- **Length:** Strictly `3..=32` characters (`HANDLE_MIN_LEN = 3`, `HANDLE_MAX_LEN = 32`). *(Note: Outbound payments to external third-party LUD-16 addresses remain compatible with standard `1..=64` LUD-16 syntax in `adapter-wallet-spark`.)*
- **Character Set:** Strictly `[a-z0-9._-]` (no `+`, no whitespace, no control chars).
- **Structural Rules:**
  - First and last characters MUST be `[a-z0-9]`.
  - Zero consecutive punctuation (`..`, `__`, `--`, `._`, `_.`, `.-`, `-.`, `_-`, `-_`).
  - Reject purely numeric strings (`^[0-9]+$`) to prevent accidental phone-number PII registration or satoshi amount confusion.
  - Reject cryptographic/payment prefixes (`npub1`, `nsec1`, `ncryptsec1`, `lnbc`, `lntb`, `lnurl1`, `bc1`, `spark1`) to prevent accidental key/invoice paste into handle fields.

#### 2. Reserved Handle Denylist, Deterministic `confusable_skeleton` & Anti-Squatting Bounds (`SEC-P4S5-04`, `SEC-P4S5-08`)
Every candidate handle computes two deterministic keys:
- **`handle_skeleton`:** Strip all `.`, `_`, `-` into lowercase `a-z0-9` (enforced `UNIQUE` across `community_handles`, blocking `mama.grace` vs `mamagrace`).
- **`confusable_skeleton` (`SEC-P4S5-08`):** Apply `handle_skeleton` THEN deterministically fold ASCII visual lookalikes: **`0 -> o`, `1 -> l`, `i -> l`, `3 -> e`, `5 -> s`, `4 -> a`**. Enforced fail-closed against BOTH `RESERVED_HANDLES` (defeating `adm1n`, `5teward`, `tr3asury`, `k1j1j1`) AND all active `VerifiedMerchant` / `Steward` handles (defeating `m4magrace`, `mamagrac3`, `mama_grace`)!
- **Canonical Reserved Handle Set (`RESERVED_HANDLES`):**
  - *Governance & Safety:* `admin`, `administrator`, `root`, `system`, `sysadmin`, `owner`, `board`, `steward`, `stewards`, `moderator`, `mod`, `mods`, `staff`, `official`, `verified`, `security`, `trust`, `safety`, `compliance`, `abuse`, `support`, `help`, `helpdesk`, `postmaster`, `webmaster`, `hostmaster`, `noreply`, `info`, `contact`, `billing`.
  - *Protocol & Infrastructure:* `api`, `www`, `mail`, `relay`, `blossom`, `media`, `pay`, `zap`, `zaps`, `wallet`, `spark`, `breez`, `nostr`, `lnurl`, `pos`, `cashier`, `merchant`, `merchants`, `shop`, `shops`, `store`, `market`, `marketplace`, `classroom`, `educator`, `educators`, `school`, `treasury`, `vault`, `escrow`, `donate`, `donations`, `grant`, `grants`, `fund`, `funds`, `community`, `townsquare`, `announcements`, `news`, `events`, `bot`, `ai`, `assistant`.
  - *Brand & Active Community Slug (`NEG-19`):* `bitcoin`, `kijiji`, plus the relay's dynamic `community_slug` (stripped of `-`, e.g., `northmarket`, `north`) and any operator-configured reserved brand slugs.
- **Enforcement (`SEC-P4S5-04`, `SEC-P4S5-08`):**
  - If `handle_normalized`, `handle_skeleton`, OR `confusable_skeleton` matches `RESERVED_HANDLES` (or any active `VerifiedMerchant`/`Steward` `confusable_skeleton`) -> fails closed with **`HANDLE_RESERVED_OR_IMPERSONATION`** (unless explicitly allocated by `Owner`/`BoardAdmin` via signed governance action for a community treasury).
  - **1-Handle-Per-Slot Constraint (`UNIQUE (pubkey_hex64, profile_slot)`):** Each member holds at most `1` Personal handle and (if active `VerifiedMerchant`) `1` Shop handle.
  - **Handle-Change Rate Limits (`ClockPort`-driven):** `ProbationMember` = `1` initial reserve / **`0` renames**; `Neighbor`+ = max **`2` renames / `30 days`** (`2,592,000s`, excess returns `RELAY_RATE_LIMITED`).
  - **Atomic Expiry Eviction & `30-Day` Privileged Cooldown Tombstone:** Inside every handle-claim transaction, expired `reserved_pending_backup` rows (`reserved_until_unix <= now`) are atomically evicted first. Whenever a `VerifiedMerchant` or `Steward` releases or renames a handle, its `(handle_skeleton, confusable_skeleton)` enters **`released_handle_cooldowns`** for **`30 days` (`2,592,000s`)**, blocking third-party post-release hijacking while allowing the prior owner or Board to reclaim!

#### 3. `NIP-43` + `NIP-05` Anti-Impersonation & Zero-Enumeration `/.well-known/nostr.json` (`SEC-P4S5-07`)
- **Zero Pre-Join Roster Leak & Active-Only Lookup (`INT-01`, `SEC-P4S5-07`):**
  - **Community Opt-In Privacy Toggle (`expose_public_nip05`):** Default **`false`** in `CommunityLnurlProfileV1` / `RelayServerConfig`. When `false`, unauthenticated `GET /.well-known/nostr.json` unconditionally returns `200 OK {"names":{}}`.
  - When `expose_public_nip05 == true`, `GET https://<community-host>/.well-known/nostr.json?name=<exact_handle>` returns `200 OK {"names":{"<handle>":"<hex64>"},"relays":{}}` **STRICTLY for `status == 'active'` non-banned `NIP-43` members** (`reserved_pending_backup` is NEVER exposed!).
  - **Uniform Anti-Oracle Response:** Missing `?name=`, empty, malformed, unknown, `reserved_pending_backup`, or banned handles ALL return the exact same **`200 OK {"names":{}}`** (zero status-code or roster-dump oracle!).
  - **Bounded Volatile IP Rate Limiter (`<= 10,000` entries, `<= 24h` TTL, `ClockPort`-driven, zero disk/DB/telemetry logs):** Rate-limits `/.well-known/nostr.json` and Mode A `/.well-known/lnurlp/{handle}` per client IP, trusting `X-Forwarded-For` **STRICTLY** when the direct peer TCP socket is an explicit configured loopback reverse proxy (`127.0.0.1` / `::1`; untrusted `X-Forwarded-For` headers are ignored!).
- **Instant Ban Eviction:** Banning a member via `revoke_member_access_live` immediately excludes them from `/.well-known/nostr.json` (`200 {"names":{}}`) AND Mode A `/.well-known/lnurlp/{handle}` (`404`).
- **System-Pinned Badges Only:** UI badges (`Verified Merchant`, `Steward`, `Educator`) render exclusively from the `NIP-43` (`kind: 13534`) roster — NEVER from self-edited `kind: 0` fields!

---

### 2.5 Conflict E: Offline Phone / Battery / Intermittent 3G (Low-Bandwidth Operational Profile)

1. **Offline Receive Never Drops Sats:** Because `breez-sdk-spark` LNURL-Pay settles into Spark statechain leaves without requiring the recipient's phone to be online, Grace can receive market payments and Townsquare zaps with her phone powered off or out of 3G coverage.
2. **Durable `PendingZapReceiptOutbox` (Delayed `kind: 9735` Relay):**
   - When the recipient's phone reconnects (app foreground or `INT-02` blind push wakeup), `AppRuntime` drains `WalletPaymentPort::drain_received_zap_receipts()`.
   - Any signed `kind: 9735` targeting a joined `LocalCommunity` (verified locally via the 7-point verifier) is persisted in `LocalPersistencePort` (`PendingZapReceiptOutbox`) and relayed over the existing `NIP-42` WebSocket in bounded batches (`<= 10` events/batch, exponential backoff `1s -> 2s -> 4s -> max 30s`, `ClockPort`-driven).
   - **Zero Background Polling Loops:** No wake-locks or timer drains on `$60–$120` Android batteries; outbox flush runs strictly when WS connects or `SdkEvent::PaymentSucceeded` fires. Entries older than `30 days` are pruned cleanly (sats are already settled in wallet!).
3. **Sender Immediate UX While Recipient Is Offline:**
   - Sender sees settled Wallet Activity immediately upon Spark settlement (`SETTLED`, with preimage) and an optimistic local Zap indicator (`"Sent · receipt syncing"`). If `LUD-21` verify already returns the signed `kind: 9735`, sender relays it immediately; otherwise recipient relays it on next sync. Both paths are `100%` idempotent by `ev.id` + `payment_hash`.
4. **Offline Profile Browsing & Draft Edits:**
   - Cached `kind: 0` profiles open `100%` offline (`p95 <= 50 ms`). Edits made offline save to `LocalPersistencePort` outbox draft (`connectivity-state="offline"`). New handle registrations queue safely (`PendingRegistration`) and surface clear retry feedback (`RELAY_UNREACHABLE` / `WALLET_SSP_UNREACHABLE`) without data loss.

---

## 3. Unified `kind: 0` Profile Model & UX Contract

### 3.1 Canonical `NostrProfileMetadata` Schema & Dual-Scope Firewall (`NEG-01`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrProfileMetadata {
    /// Normalized short handle (3..=32 ASCII `a-z0-9._-` for community profiles).
    pub name: String,
    /// Human-readable display name (1..=64 UTF-8 chars, plain text, zero HTML).
    pub display_name: String,
    /// Plain-text bio (0..=500 UTF-8 chars, Zero-GPS verified).
    #[serde(default)]
    pub about: String,
    /// Optional EXIF-stripped Blossom `https://` avatar URL (Class B-1 local / Class A public).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// Optional EXIF-stripped Blossom `https://` banner URL (Class B-1 local / Class A public).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    /// Wallet-bound Lightning Address (`None` strictly while `WalletBackupState::LockedUnbacked`!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lud16: Option<String>,
    /// Community or portable `NIP-05` identifier (`handle@domain`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
    /// Optional `https://`-only website (`<= 256` chars, Zero-GPS checked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Coarse Zero-GPS area label (0..=64 chars, e.g. "North Market District" — NEVER GPS or home address!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood_label: Option<String>,
    /// Optional 64-hex `shop_pubkey` (set on Personal `kind: 0`; rendered ONLY when reciprocally verified!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_shop_pubkey: Option<String>,
    /// Optional 64-hex `owner_pubkey` (set on Shop `kind: 0` to reciprocally confirm owner link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_owner_pubkey: Option<String>,
}
```

**Strict Validation & Dual-Scope `kind: 0` Rules (`core-protocol-engine::handles_and_profiles` — `SEC-P4S5-05`, `SEC-P4S5-08`):**
- **HTML, Control-Char & Unicode BiDi Sanitization (`SEC-P4S5-08`):** `display_name`, `about`, `neighborhood_label`, and `kind: 9734` zap comments MUST pass `reject_raw_html_or_script` AND fail closed on ASCII control chars (`<= 0x1F` except `\n` in `about`, `0x7F`) and Unicode BiDi override / isolate / zero-width chars (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200B..=U+200F`, `U+FEFF`) (`PROFILE_METADATA_INVALID`).
- **Zero-GPS Enforcement (`NEG-05`):** `about`, `neighborhood_label`, `website`, and `display_name` MUST pass `contains_gps_pattern` (`geo:`, `maps.google.com`, `openstreetmap.org/#map=`, raw `lat,lon` pairs -> `ZERO_GPS_VIOLATION`).
- **Media Origin Lock & Website Validation (`INT-03`, `SEC-P4S5-08`):**
  - `picture` and `banner` MUST be `https://`-only (`http://`, `data:`, `javascript:`, `file:` rejected with `PROFILE_METADATA_INVALID`). For **`LocalCommunity`** profiles, `picture` and `banner` are **strictly pinned to the community's own verified `blossom_url` origin** (`https://<blossom_host>/blossom/<sha256_hex64>` — zero arbitrary third-party tracking pixels!). Uploads pass through `MediaBlobPort` EXIF/IPTC/XMP strip + raster MIME allowlist (`JPEG`/`PNG`/`WebP` only, `<= 5 MB`).
  - `website` MUST pass strict `https://` public-FQDN validation (no IP literals, no `.localhost`/`.local`/`.internal`/`.arpa`/`.lan`/`.home`, no `@` credentials, no fragments/backslashes, no GPS coord URLs — `PROFILE_METADATA_INVALID` / `ZERO_GPS_VIOLATION`).
- **Decision A2 Lock (`NEG-09`):** If `backup_state != WalletBackupState::Active`, `lud16` MUST be `None` (attempting to publish a non-null `lud16` on an unbacked wallet fails closed with `WALLET_BACKUP_REQUIRED`).
- **Dual-Scope `NEG-01` Separation:**
  - `LocalCommunity` `kind: 0`: carries `["-"]` (`NIP-70`), allows `neighborhood_label`, community `blossom_url`-pinned Class B-1 `picture`/`banner`, community `lud16`, and `linked_shop_pubkey`.
  - `PublicInternational` `kind: 0` (opt-in only): omits `["-"]`, **strips `neighborhood_label`**, **rejects any Class B-1 private community Blossom URL** (`RELAY_SCOPE_LEAK_BLOCKED` — enforced inside `scope_firewall.rs` as well as `handles_and_profiles.rs`!), and publishes only the user's selected public `lud16`.
- **Strict Bidirectional Reciprocity on `linked_shop_pubkey` <-> `linked_owner_pubkey` (`SEC-P4S5-05`):**
  - `PublicProfileSheet` renders `"View Verified Shop →"` (on a Personal profile) OR `"Owned by …"` (on a Shop profile) **ONLY** when ALL three invariants hold:
    1. `shop_pubkey` holds active `VerifiedMerchant` status in the `NIP-43` roster;
    2. The Personal profile's signed `LocalCommunity` (`["-"]`) `kind: 0` carries `linked_shop_pubkey == Some(shop_pubkey)`; **AND**
    3. The Shop profile's signed `LocalCommunity` (`["-"]`) `kind: 0` carries `linked_owner_pubkey == Some(personal_pubkey)`.
  - Blocks BOTH forward spoofing (`EvilUser -> MamaGraceShop`) AND reverse spoofing (`EvilShop -> Steward`)!

### 3.2 Settings → Profiles (1 Settings Entry, 2 Visually Distinct Profiles)

Aligned with `DESIGN.md` v2 and `apps/client_flutter/lib/presentation/tabs/settings_tab.dart` (strictly preserving `Key('toggle_dock_labels')` visibility at `320x640`):

- **Entry Points in Settings Tab:**
  1. Tapping the compact Espresso header profile strip (`_buildSettingsHeaderContent`, `Key('settings_header_profile_strip')`) directly opens `ProfilesSettingsSheet`.
  2. A compact **`Profiles`** tile (`Key('settings_profiles_tile')`, subtitle `"Personal & Shop · Lightning Address"`) inside the Preferences card opens the exact same `ProfilesSettingsSheet`.
- **Inside `ProfilesSettingsSheet` (Single Place, Clear Visual Separation & Explicit Address Labels):**
  - **Mandatory UI Address Copy Distinction (Batch 1 Amendment):** Every Lightning Address picker and status row MUST clearly distinguish three address classes:
    1. **"Permanent Kijiji Address (always yours)"** — default active visible address (`<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>`), always provisioned first on backup activation (`LockedUnbacked -> Active`) and retained for life.
    2. **"Community Alias (via `<Community>`)"** — shown strictly as an optional claim & active-default toggle when the active community advertises Mode A or Mode B custom-domain LNURL in `NIP-11` (both addresses remain live simultaneously on the same Spark wallet).
    3. **"Custom Address (BYO)"** — optional user-supplied verified HTTPS `lud16` or `NIP-44`-only `NIP-47` NWC override.
  - **Segmented / Stacked Dual-Profile Layout:**
    1. **Personal Profile Section** *(Borderless `#FFFFFF` card with Espresso `#1E1512` `"PERSONAL"` pill)*:
       - Shows avatar, `display_name`, `@handle`, LTR-isolated `npub1…`, **Active Lightning Address** labeled with its exact class (**"Permanent Kijiji Address (always yours)"** `⚡ grace@<platform-domain>` with green `#0F9F8F` `"Spark Active"` pill, OR **"Community Alias (via `<Community>`)"** `⚡ grace@community-a.example` if opted in, OR **"Custom Address (BYO)"**, OR Sun-Gold `"Reserved — Complete Backup Kit"` CTA under Decision A2), `about`, `neighborhood_label`, `website`.
       - Inline actions: **Edit Profile** (`name`/`display_name`/`about`/`neighborhood_label`/`website`/EXIF-stripped avatar), **Lightning Address** (Claim/Rename Permanent Kijiji Address, optional Claim/Toggle **"Community Alias (via `<Community>`)"** when advertised in `NIP-11`, or **"Custom Address (BYO)"**; surfaces one calm banner whenever Automatic Safe Fallback restores the Permanent Kijiji Address), and **Preview Public Profile**.
    2. **Shop Profile Section** *(Visually distinct borderless `#FFFFFF` card with **`4px` Sun-Gold `#F9C53D` left accent strip** + Sun-Gold `"VERIFIED SHOP"` pill — unmistakable separation from Personal!)*:
       - **Shop Owner (`VerifiedMerchant` matching `shop_pubkey`):** Full edit access to Shop `display_name`, Shop `about`, Shop `neighborhood_label` (e.g., `"Stall #4, Central Market"`), Shop avatar/banner, and **Owner-Only Shop Lightning Address** (defaulting to **"Permanent Kijiji Address (always yours)"** `⚡ mamagrace@<platform-domain>`, with optional **"Community Alias (via `<Community>`)"** or **"Custom Address (BYO)"**). Every active Shop `lud16` switch is gated by `shop_vault` Spend PIN + explicit disclosure: *"Changing your shop's Lightning Address displays a 72-hour safety notice to customers"* (`payoutTargetChangedRecently`). Shows distinct `shop_npub` (LTR-isolated) and shortcut to `My Shop · POS`.
       - **Delegated Staff (`shop_manager` / `cashier_pos`):** Read-only Shop card with explicit lock strip (*"Read-only — Only the Shop Owner can edit Shop Profile or Lightning Address"*; write controls disabled & rejected fail-closed in Rust).
       - **Non-Merchant Member:** Compact informational card (*"Accepting sats at a stall? Ask a Community Steward for Verified Merchant status."*).

### 3.3 Unified `PublicProfileSheet` (Clickable Everywhere)

One reusable Tier-3 modal/sheet (`apps/client_flutter/lib/presentation/screens/public_profile_sheet.dart`) opens from every member or merchant surface across the app:

| App Surface | Clickable Trigger Widget | Target `pubkey` Opened | Initial Scope |
|---|---|---|---|
| **Townsquare (`townsquare_tab.dart`)** | Post `CircleAvatar` + `authorName` (`Key('post_author_tap_<id>')`) | `post.authorPubkey` | Active `_townsquareScope` (`community` or `international`) |
| **Market — Products (`market_tab.dart`)** | Merchant subtitle (`item.merchantName`, `Key('product_merchant_tap_<id>')`) | `item.merchantPubkey` | `community` |
| **Market — Merchants (`market_tab.dart`)** | Merchant directory card (`Key('merchant_card_tap_<id>')`) | `merchant.shopPubkey` | `community` |
| **Wallet — Activity & Contacts (`wallet_tab.dart`)** | Activity row counterparty (`Key('wallet_activity_profile_<id>')`) | `activity.counterpartyPubkey` *(when known)* | `community` |
| **DMs (`townsquare_tab.dart` DMs scope)** | Peer conversation header / avatar | Peer `pubkey` | `community` |

**`PublicProfileSheet` Anatomy:**
1. **Identity Header:** Banner (or Espresso gradient), `56px` circular avatar, `display_name`, `@handle` + verified `NIP-05` icon (only if verified), **System-Pinned `NIP-43` Role Pill** (`Verified Merchant`, `Steward`, `Educator`, `Neighbor`), LTR-isolated copyable `npub1…`, coarse Zero-GPS `neighborhood_label`, `about`, safe `website` link chip (external-link confirmation), and reciprocal `"View Linked Shop →"` pill when verified.
2. **Wallet-Bound Lightning Address Pill:** LTR-isolated active `lud16` (e.g. `⚡ mamagrace@<platform-domain>` or opted-in Community Alias, copyable); if Shop `lud16` changed within `72h`, renders an amber caution banner (`payoutTargetChangedRecently` / `WALLET_PAYOUT_TARGET_RECENTLY_CHANGED`).
3. **Three Primary Action Pills** (`>= 44px` hit target, Urdu RTL safe, `whitespace-nowrap`, outlined vector icons — zero emojis!):
   - **`Follow` / `Following`** (scope-isolated `kind: 3` follow toggle; zero `NEG-01` cross-scope leaks).
   - **`DM`** (opens `NIP-17`/`NIP-59` E2EE DM sheet; `NIP-04` forbidden).
   - **`Zap / Pay`** (tapping **`Zap`** opens the compact **Zap Sheet** with `21` / `100` / `500` / custom sats chips + optional `<= 140` char comment, pre-bound to the profile's verified active `lud16` + `pubkey`; enforces Decision A2, Quick-Zap `<= 1,000 sats` vs Spend PIN, and 72h anti-swap check; disabled cleanly if `lud16 == null` or offline). *(On Townsquare posts, 1-tap on `⚡` executes instant Quick-Zap at the user's configurable default, e.g. `21 sats`, while long-press on `⚡` opens the exact same compact Zap Sheet with comments automatically hidden/stripped on restricted private channels per `NEG-01`.)*
4. **Adaptive Context Tabs:**
   - **`Posts`:** Author's posts strictly filtered by caller's `NIP-29` channel ACLs (`0` restricted-channel leaks).
   - **`Listings`:** Author's active `NIP-99` `member_p2p` or Merchant product listings.
   - **`Shop & Deals`** *(displayed ONLY for active `VerifiedMerchant` profiles)*: Active `verified_merchant_discount` cards (with `NIP-40` expiry badge & `Pay & Claim` CTA).
5. **Safety Footer:** `"Report (Confidential NIP-56)"` & `"Mute"`.

---

## 4. Concrete Phase 4 Slice 5 Implementation Blueprint (100% Offline-Deterministic, Zero New Crates)

### 4.1 Exact Slice 5 File Map & Blast-Radius Tiers

Every path below respects [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](BOUNDED_CONTEXTS_AND_TIER_MAP.md) §4 (default-deny to Tier 1 for unmapped paths) and adds **zero new external Cargo or Dart packages**:

| Layer / File Path | Blast-Radius Tier | Exact Slice 5 Responsibility |
|---|---|---|
| `crates/core-types/src/{constants,error,models}.rs` | **Tier 1** | `DEFAULT_FALLBACK_LNURL_DOMAIN`, handle/profile constants, 4 new `ErrorCode`s, `CommunityLnurlProfileV1`, `ProfileSlot`, `LightningAddressState`, `NostrProfileMetadata`, `LightningAddressInfo`, `VerifiedZapReceiptSummary` |
| `crates/core-ports/src/domain.rs` | **Tier 1** | Extend `WalletPaymentPort` with `check_lightning_address_available`, `register_lightning_address`, `current_lightning_address`, transfer authorize/claim, `execute_nip57_zap`, `drain_received_zap_receipts` |
| `crates/core-protocol-engine/src/handles_and_profiles.rs` | **Tier 1** | Pure zero-I/O handle normalization, `RESERVED_HANDLES`, `handle_skeleton` & `confusable_skeleton`, `validate_profile_metadata` (HTML/BiDi/Zero-GPS, community Blossom origin pin, Decision A2, `NEG-01` scope), `default_platform_lnurl_domain` + `resolve_optional_community_alias_domain` (Batch 1 update to `resolve_effective_lnurl_domain`) |
| `crates/core-protocol-engine/src/nip57.rs` *(new)* | **Tier 1** | Pure zero-I/O Bech32 mainnet BOLT11 decoder (checksum, uniform case, single `p`/`h` tags, `amount_msat`, optional `preimage` SHA-256), `build_scoped_zap_request_tags` (exact 2-element `relays`), 7-point `verify_nip57_zap_receipt`, positive zappable-kind allowlist |
| `crates/core-protocol-engine/src/{scope_firewall,directory_and_gps}.rs` | **Tier 1** | Extend `validate_outbound_scope` scanning ALL `relays` elements (`skip(1)`), strict outer-`-`-less `9735` guard, `kind: 0` private Blossom block; extend `validate_nip11_compliance` for `lnurl_profile` & pinned `authoritative_lnurl_nostr_pubkey` |
| `crates/core-redaction/src/lib.rs` | **Tier 1** | Extend 16-class R3.3 scrubber (`SEC-P4S5-06`) for `lud16`/`nip05`/`lightning_address`/`zap_*`/`kind_9734`/`kind_9735`/`transfer_code`/`profile_about`/`picture_url`/`banner_url`, `contains_json_kind` `9734`/`9735`, `/.well-known/lnurlp/`, `/.well-known/nostr.json?name=`, & `xfer_<hex>` |
| `crates/adapter-wallet-spark/src/lib.rs` | **Tier 1** | Implement new `WalletPaymentPort` methods + Tier-1 SSRF parity (`adapter-push-allowlist`), pre-pay bounds checks (`SEC-P4S5-03`), deterministic offline Bech32 BOLT11 generator (`description_hash`), & BIP-340 `kind: 9735` test signer |
| `crates/app-runtime/src/{lib.rs,security/mod.rs,ffi_cabi.rs}` | **Tier 1** | Dual Personal + Shop `SeparatedKeyVault` (independent Spend PIN sessions, `shop_pubkey != personal_pubkey`, dual-wipe on lock/drop) & `SparkWalletAdapter` slots; `RedactedQuizWords`; redacted `Debug` on all 7 commands; `PendingZapReceiptOutbox`; persistent customer `last_seen_target`; FFI exports |
| `crates/app-runtime/src/queries/mod.rs` | **Tier 2** | `ProfilesSnapshotDto` and `PublicProfileSnapshotDto` builders (strict bidirectional shop reciprocity) |
| `migrations/relay_{sqlite,postgres}/0002_handles_profiles_and_zaps.sql` *(new)* | **Tier 1** | Reversible expand-only SQLite + PostgreSQL parity migrations (`community_handles` with `UNIQUE (pubkey_hex64, profile_slot)`, `released_handle_cooldowns`, `zap_receipt_payments`, `community_members.payout_target_updated_at_unix`) |
| `services/relay-server/src/startup_preflight.rs` | **Tier 1** | `RelayServerConfig.lnurl_profile`, pinned `authoritative_lnurl_nostr_pubkey`, Mode A `zap_receipt_publisher_pubkey != owner` collision check, & `NIP-11` emission |
| `services/relay-server/src/live_revocation.rs` | **Tier 1** | Thread `effective_channel_scope: Option<&str>` through `send_backfill_frame_if_alive` and `broadcast_authorized_event` inside the unified mutex lock (`SEC-P4S5-01`) |
| `services/relay-server/src/sovereign_export.rs` | **Tier 1** | Export & preserve `event_channel_scopes` (incl. `kind: 9735`!), `payout_target_updated_at_unix`, `community_handles`, `released_handle_cooldowns`, and `zap_receipt_payments` with full re-import verification (`SEC-P4S5-01`, `SEC-P4S5-10`) |
| `services/relay-server/src/ws_transport/mod.rs` | **Tier 2** | Authenticated `PUT /api/v1/handles/{slot}` (`NIP-98`), zero-oracle `GET /.well-known/nostr.json` (`expose_public_nip05` + loopback-only XFF bounded IP limiter), Mode A `GET /.well-known/lnurlp/{handle}`, config-only `WsPeerKind::ModeAZapPublisher`, NIP-01 replaceable `kind: 0`, 7-point `kind: 9735` + `effective_channel_scope` on `REQ` |
| `apps/client_flutter/lib/application/{community_models,app_runtime_facade,ffi_app_runtime_facade}.dart` | **Tier 2** | Profile/Zap Dart DTOs, `AppRuntimeFacade` methods, `FakeAppRuntimeFacade` + live FFI bindings |
| `apps/client_flutter/lib/presentation/screens/{profiles_settings_sheet,public_profile_sheet}.dart` *(new)* | **Tier 3** | Settings → Profiles (Personal + Shop) sheet & universal clickable `PublicProfileSheet` |
| `apps/client_flutter/lib/presentation/{app_shell.dart,tabs/{settings,townsquare,market,wallet}_tab.dart}` | **Tier 3** | Wire clickable profile triggers everywhere + Settings Profiles entrypoint (keeping `toggle_dock_labels` visible at `320x640`) |
| `tests/neg_suites/**` | **Tier 1** | Extended `NEG-01`/`03`/`05`/`06`/`08`/`09`/`13` + new `NEG-15` Handle/Zap/Profile offline security suite |

### 4.2 Rust Core & `AppRuntime` Command Contract (`SEC-P4S5-04`, `SEC-P4S5-05`, `SEC-P4S5-06`)

New `RuntimeCommand` variants (`crates/app-runtime/src/lib.rs` — zero caller-supplied clock parameters per `SEC-P4S1-03`, with **mandatory custom redacted `fmt::Debug` on ALL 7 variants** redacting PINs, quiz words, handles, `lud16`, zap comments, profiles, and pubkeys per `DAG-05` & `SEC-P4S5-06`):
1. `ProvisionShopAccount { initial_spend_pin: RedactedPin }` — Native-only (`KeystoreUnavailable` on Web); generates independent Shop BIP-39 + `shop_npub` vault (`shop_pubkey != personal_pubkey`) in `WalletBackupState::LockedUnbacked` with its own isolated Spend PIN session.
2. `CompleteShopBackupQuiz { word_indices: [usize; 3], user_words: RedactedQuizWords }` — Wraps the 3 user quiz words in a `Zeroize + ZeroizeOnDrop` redacted type (`RedactedQuizWords`, `SEC-P4S5-06`); independent Decision A2 activation for `shop_vault`.
3. `ReserveOrRegisterLightningAddress { slot: ProfileSlot, username: String, community_domain: Option<String> }` — Enforces handle validation, Decision A2 (`ReservedPendingBackup` if unbacked, `ActiveSparkBound` if active), ALWAYS provisions the **Permanent Kijiji Address** (`DEFAULT_PLATFORM_LNURL_DOMAIN` / `DEFAULT_FALLBACK_LNURL_DOMAIN`) first on activation, supports claiming an optional Community Alias when `community_domain` is explicitly requested by the member + explicit active-default switching + Automatic Safe Fallback to the Permanent Kijiji Address, and enforces **independent `shop_vault` Spend PIN** + 72h anti-swap notice when `slot == ProfileSlot::Shop`.
4. `SetCustomByoLightningAddress { slot: ProfileSlot, lud16: String }` — Enforces **Decision A2 `require_wallet_backup_active`** (`WALLET_BACKUP_REQUIRED`, `SEC-P4S5-04`), HTTPS SSRF-safe LUD-16 validation (`SEC-P4S5-03`), **independent `shop_vault` Spend PIN** for `Shop` (`SEC-P4S5-05`), and updates `payout_target_updated_at_unix` (NEVER trusts caller-supplied `lnurl_nostr_pubkey` on platform or community domains — `SEC-P4S5-02`!).
5. `UpdateProfileMetadata { slot: ProfileSlot, scope: RelayScope, profile: NostrProfileMetadata }` — Validates via `validate_profile_metadata` (HTML/BiDi/Zero-GPS, community Blossom origin pin, Decision A2, `NEG-01` scope), enforces Owner-only role gate on Shop (`MERCHANT_MANAGER_PAYOUT_EDIT_FORBIDDEN`/`MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN`), signs & stores `kind: 0`.
6. `SendNip57Zap { scope: RelayScope, recipient_pubkey: String, target_event_id: Option<String>, target_channel_h: Option<String>, amount_sats: u64, comment: String, idempotency_key: String }` — Invoked by both 1-tap `⚡` Quick-Zap (configurable default, e.g., `21 sats`) and compact Zap Sheet (`21`/`100`/`500`/custom + `<= 140` char comment, forced empty on restricted private channels per `NEG-01`); enforces Decision A2, Quick-Zap (`<= 1,000 sats` only if verified community & zero warnings) vs Spend PIN, persistent `LocalPersistencePort` + relay `72h` anti-swap check (`payoutTargetChangedRecently`), pre-pay SSRF/BOLT11 bounds check (`SEC-P4S5-03`), builds exact-length scoped `9734`, settles via `WalletPaymentPort`, runs 7-point verify on `9735`, and enqueues verified `9735` for community relay delivery.
7. `ToggleFollowUser { scope: RelayScope, target_pubkey: String }` — Strictly scope-isolated follow list update.

> **Client Persistence Note (Zero DB Migration Churn):** Existing `0002_handles_profiles_and_zaps.sql` (`community_handles.lnurl_domain`) already stores the active visible domain per `(pubkey_hex64, profile_slot)` on the Community Relay without schema breakage. Client-side `LocalPersistencePort` persists per `ProfileSlot`: `permanent_platform_lud16`, optional `community_alias_lud16`, optional `byo_lud16`, and explicit `ActiveAddressPreference` (`PermanentPlatform` [default] | `CommunityAlias` | `CustomByo`) so Automatic Safe Fallback executes deterministically offline/online.

### 4.3 Relay Server Endpoints, Replaceable `kind: 0`, Sovereign Export & Migration (`SEC-P4S5-01`, `SEC-P4S5-04`, `SEC-P4S5-07`, `SEC-P4S5-09`, `SEC-P4S5-10`)

**Migration `0002_handles_profiles_and_zaps.sql` (Expand-Only, Reversible — Identical Semantics Across `migrations/relay_sqlite/` & `migrations/relay_postgres/`):**
```sql
ALTER TABLE community_members ADD COLUMN payout_target_updated_at_unix INTEGER;

CREATE TABLE IF NOT EXISTS community_handles (
    handle_normalized TEXT PRIMARY KEY NOT NULL,
    handle_skeleton TEXT NOT NULL UNIQUE,
    confusable_skeleton TEXT NOT NULL,
    pubkey_hex64 TEXT NOT NULL,
    profile_slot TEXT NOT NULL CHECK (profile_slot IN ('personal', 'shop')),
    status TEXT NOT NULL CHECK (status IN ('reserved_pending_backup', 'active')),
    lnurl_domain TEXT NOT NULL,
    lnurl_nostr_pubkey TEXT,
    reserved_until_unix INTEGER,
    rename_count_30d INTEGER NOT NULL DEFAULT 0,
    last_renamed_at_unix INTEGER,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    UNIQUE (pubkey_hex64, profile_slot)
);
CREATE INDEX IF NOT EXISTS idx_community_handles_confusable ON community_handles (confusable_skeleton);

CREATE TABLE IF NOT EXISTS released_handle_cooldowns (
    handle_skeleton TEXT PRIMARY KEY NOT NULL,
    confusable_skeleton TEXT NOT NULL,
    prior_pubkey_hex64 TEXT NOT NULL,
    cooldown_until_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS zap_receipt_payments (
    payment_hash TEXT PRIMARY KEY NOT NULL,
    receipt_event_id TEXT NOT NULL UNIQUE,
    target_event_id TEXT,
    recipient_pubkey TEXT NOT NULL,
    amount_msat INTEGER NOT NULL CHECK (amount_msat > 0),
    created_at_unix INTEGER NOT NULL
);
```

**HTTP & WebSocket Contract Extensions in `services/relay-server/src/ws_transport/mod.rs`:**
- **Authenticated Handle Write Seam (`PUT /api/v1/handles/{slot}`, `SEC-P4S5-09`):**
  - `slot` in `personal | shop`. Authenticated via single-use **`NIP-98` (`kind: 27235`) `X-Nostr-Auth`** reusing `authenticate_blossom_member`'s hardened invariants (`±60s` clock skew, exact canonical origin+path `u`-tag, `method == "PUT"`, request body `SHA-256` `payload`-tag, BIP-340 sig, active non-banned `NIP-43` member check, single-use bounded replay cache, per-pubkey rate cap).
  - Enforces `profile_slot = 'shop'` strictly for active `VerifiedMerchant` (`ShopManager`/`CashierPos` -> `MERCHANT_MANAGER_PAYOUT_EDIT_FORBIDDEN`/`MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN`), atomic eviction of expired `reserved_pending_backup` rows, `ProbationMember` (`0` renames) / `Neighbor+` (`<= 2 / 30d`) rename limits, `30d` `released_handle_cooldowns` for privileged handles, server-pinned `lnurl_nostr_pubkey` (`SEC-P4S5-02`), and atomic `pinned_payout_target` + `payout_target_updated_at_unix` update for Shop handles!
- **Canonical `NIP-01` Replaceable `kind: 0` Semantics (`SEC-P4S5-09`):**
  - Inside a single DB transaction for `(kind = 0, pubkey = ev.pubkey)`: compare against existing `kind: 0` row; accept and atomically delete older `kind: 0` row(s) ONLY when **`new.created_at > old.created_at` OR (`new.created_at == old.created_at && new.id < old.id`)**; stale replays (`new.created_at < old.created_at`) are rejected/no-op so old `lud16` profiles can never overwrite newer bindings. For `VerifiedMerchant` Shop `kind: 0`, verifies `lud16` consistency with `pinned_payout_target` and atomically stamps `payout_target_updated_at_unix = clock.now_unix()` on Owner target change.
- **Public Discovery Routes (`SEC-P4S5-07`):**
  - `GET /.well-known/nostr.json` — Gated by `expose_public_nip05` (default `false`); resolves **ONLY `status == 'active'` non-banned members** on exact `?name=<handle>`; returns uniform **`200 OK {"names":{}}`** for missing/unknown/reserved/banned/malformed queries; CORS `*`; guarded by volatile RAM-only bounded (`<= 10,000` entries, `<= 24h` TTL, `ClockPort`-driven) per-IP rate limiter trusting `X-Forwarded-For` **ONLY** from configured loopback reverse proxies (`127.0.0.1` / `::1`).
  - `GET /.well-known/lnurlp/{handle}` — Active in Mode A (`SelfHostedCommunityLnurl`); serves LUD-16 + NIP-57 metadata strictly for **`status == 'active'` non-banned members** (`404` for `reserved_pending_backup` or banned) under the same bounded loopback-XFF IP rate limiter. In Mode B (`BreezManagedCustomDomain`), `infra/caddy/` proxies `/.well-known/lnurlp/*`, `/lnurlp/*`, `/lnurlpay/*` to Breez upstream while keeping `/`, `/api/v1/handles/*`, and `/.well-known/nostr.json` on `relay-server`.
- **Sovereign Exit Export Parity (`services/relay-server/src/sovereign_export.rs`, `SEC-P4S5-01`, `SEC-P4S5-10`):**
  - `ExportedMemberRecord` adds `payout_target_updated_at_unix: Option<i64>`.
  - `SovereignExportPayload` adds `event_channel_scopes: BTreeMap<String, String>` (preserving inherited `channel_scope` on `kind: 9735`!), `community_handles`, `released_handle_cooldowns`, and `zap_receipt_payments` (all covered by `manifest_sha256` + Owner Schnorr `manifest_event`, and verified on fresh SQLite/PostgreSQL re-import!).

### 4.4 Pillar R3.3 Telemetry Redaction Invariant & `core-redaction` Extensions (`SEC-P4S5-06`)

By direct inspection of `crates/core-redaction/src/lib.rs` (lines 111, 329, 430–456), `classify_forbidden_key()` trips on ANY key containing `"lnurl"` AND `contains_email()` flags any `local@domain.tld` string as `RedactionClass::MemberPersonalPii`, tripping `TELEMETRY_REDACTION_HALT`!
- **Safe Structured Telemetry Allowlist Key Naming (`SEC-P4S5-06`):** Emit ONLY `{ trace_id, module_boundary, error_code, profile_slot, address_rail_mode, handle_sha256_prefix8 }` — **NEVER** use `"lnurl_mode"` as a telemetry key name (renamed strictly to **`"address_rail_mode"`**), and **NEVER** emit raw `lud16`, `nip05`, `bolt11`, `preimage`, `xfer_*`, or `kind: 9734` comment strings!
- **Mandatory Slice 5 Extensions to `crates/core-redaction/src/lib.rs` (`SEC-P4S5-06`):**
  - Extend `classify_forbidden_key()` to intercept: `lud16`, `nip05`, `lightning_address`, `zap_comment`, `zap_note`, `zap_request`, `kind_9734`, `kind_9735`, `transfer_code`, `address_transfer`, `profile_about`, `picture_url`, `banner_url`.
  - Extend `scrub_text_value()` with: `contains_json_kind(&lower, "9734")`, `contains_json_kind(&lower, "9735")`, `/.well-known/lnurlp/`, `/.well-known/nostr.json?name=`, and linear-time `contains_hex_prefixed_token(&lower, "xfer_", 16)` for `xfer_<hex>` address-transfer tokens!

### 4.5 Deterministic Offline Verification Matrix (Slice 5 Exit Gate)

All tests below MUST run `100%` offline via `SQLX_OFFLINE=true cargo test --workspace --offline` and `flutter test --no-pub --concurrency=4` across `N >= 3` consecutive zero-flake runs (plus Stage 6 `just test-storage-parity` across SQLite + PostgreSQL):

| Suite ID | Mandatory Deterministic Assertions (Slice 5) |
|---|---|
| **`NEG-01` (Ext)** | `LocalCommunity` `9734`/`9735` rejects missing/duplicate/`len != 2` `relays` tags AND multi-element public-relay smuggling (`["relays", "wss://community-a.example", "wss://damus.io"]` -> `RELAY_SCOPE_LEAK_BLOCKED`); `PublicInternational` `kind: 0` rejects Class B-1 community Blossom URLs & strips `neighborhood_label`; `kind: 9735` wrapping a `["-"]` `9734` is blocked from `PublicRelayPool`; restricted-channel zap comments are hidden in UI & forced empty `""` on external LNURL calls. |
| **`NEG-03` (Ext)** | SSRF guard parity (`SEC-P4S5-03`: `http://`, non-443, redirects, RFC1918/loopback/link-local/metadata/ULA/IPv4-mapped DNS IPs, `.arpa`/`.lan`/`.home`/`xn--` blocked); forged `kind: 9735` (unpinned/wrong signer pubkey, client-supplied signer override attempt, bad BIP-340 sig, bad BOLT11 Bech32 checksum/mixed case/duplicate `p` or `h` tag, mismatched `description_hash`, mismatched `preimage`, mismatched `amount_msat`, amountless BOLT11, duplicate `payment_hash`, non-zappable target kind like `1059`/`30024`/`39000`) fails closed with uniform `WALLET_ZAP_RECEIPT_INVALID`; Shop `lud16` changed `<= 72h` OR disagreeing with persisted `LocalPersistencePort` `last_seen_target` trips `WALLET_PAYOUT_TARGET_RECENTLY_CHANGED` and blocks Quick-Zap. |
| **`NEG-05` (Ext)** | Zero-GPS + HTML/control/BiDi/zero-width ban enforced on `kind: 0` `display_name`/`about`/`neighborhood_label`/`website` and `9734` comments; `LocalCommunity` `picture`/`banner` pinned strictly to community `blossom_url`; `GET /.well-known/nostr.json` returns uniform `200 {"names":{}}` when `expose_public_nip05 == false` or on missing/unknown/reserved/banned queries (`0` roster leak); loopback-only `X-Forwarded-For` IP rate limit verified. |
| **`NEG-06`/`NEG-08` (Ext)** | `shop_manager` & `cashier_pos` attempting `PUT /api/v1/handles/shop` or Shop `kind: 0` fail closed (`MERCHANT_MANAGER_PAYOUT_EDIT_FORBIDDEN` / `MERCHANT_POS_PAYOUT_EDIT_FORBIDDEN`); Personal Spend PIN NEVER unlocks Shop `lud16`/transfer/send (`SEC-P4S5-05`); forward (`EvilUser -> Shop`) AND reverse (`EvilShop -> Steward`) non-reciprocal links are suppressed. |
| **`NEG-09` (Ext)** | Decision A2 blocks `register_lightning_address`, `SetCustomByoLightningAddress`, `authorize_lightning_address_transfer`, `claim_lightning_address_transfer`, and non-null `lud16` while `LockedUnbacked` (`WALLET_BACKUP_REQUIRED`, `/.well-known/lnurlp/{handle}` = `404`, `/.well-known/nostr.json` = `{"names":{}}`), then auto-activates to `ActiveSparkBound` on 3-word quiz pass; `ProvisionShopAccount` fails closed on Web (`KeystoreUnavailable`); `lock_and_wipe_session()` wipes BOTH vaults & BOTH wallets. |
| **`NEG-13` (Ext)** | `kind: 9735` targeting a `#program-mothers` post (`e`-tag AND `a`-tag) inherits `channel_scope = "program-mothers"` across `REQ` backfill (`send_backfill_frame_if_alive`), live `broadcast_authorized_event`, AND `sovereign_export.rs` export -> fresh-DB re-import (`0` leaks to unauthorized `neighbor`); Mode A `WsPeerKind::ModeAZapPublisher` cannot `REQ` any channel or submit `kind != 9735`; banned member immediately disappears from `/.well-known/nostr.json` and `/.well-known/lnurlp/{handle}`. |
| **`NEG-15` (Ext — Batch 1)** | Handle validator rejects `RESERVED_HANDLES`, Unicode homoglyphs, `handle_skeleton` & `confusable_skeleton` (`adm1n`, `5teward`, `m4magrace`, `mama.grace`), pure numbers, key prefixes; enforces `UNIQUE (pubkey_hex64, profile_slot)`, `ProbationMember` `0` renames, `Neighbor+` `2/30d` renames, atomic expiry eviction, `30d` `released_handle_cooldowns`, and NIP-01 replaceable `kind: 0` anti-replay; backup activation ALWAYS provisions **Permanent Kijiji Address** first as active default for both Personal & Shop even when community advertises Mode A/B; opting into a **Community Alias** keeps both addresses live simultaneously with `0` fund loss; switching Verified Shop active `lud16` (Kijiji <-> Alias <-> BYO) requires `shop_vault` Spend PIN + triggers 72h `payoutTargetChangedRecently` notice; permanent leave/move, revocation, or alias domain unavailability triggers **Automatic Safe Fallback** to Permanent Kijiji Address + one calm notification; closed-community `NIP-57` Path 1 verified `9735` works for both Permanent Kijiji Address (pinned `platform_lnurl_nostr_pubkey`) and Community Alias; offline `PendingZapReceiptOutbox` relays `9735` idempotently; `RedactionGate` proves `0` leaks on `address_rail_mode` and intercepts all extended R3.3 classes (`lud16`, `9734`/`9735`, `xfer_*`, `/.well-known/lnurlp/`). |
| **Flutter Widget + FFI Parity** | Settings -> Profiles renders Personal + distinct Sun-Gold Shop cards (read-only for staff) with explicit **"Permanent Kijiji Address (always yours)"** / **"Community Alias (via `<Community>`)"** / **"Custom Address (BYO)"** labels while keeping `Key('toggle_dock_labels')` visible at `320x640`; Townsquare 1-tap `⚡` fires Quick-Zap (`21 sats` default, PIN above threshold or on warning); long-press `⚡` and `PublicProfileSheet` `Zap` open compact Zap Sheet (`21`/`100`/`500`/custom + `<= 140` char comment hidden on restricted channels); tapping authors/merchants in Townsquare, Market, and Wallet opens `PublicProfileSheet` with `Follow`, `DM`, `Zap / Pay`, LTR-isolated `lud16`/`npub` in Urdu RTL, and `Shop & Deals` tab for Verified Merchants; live host-dylib FFI parity verifies `ProvisionShopAccount`, `CompleteShopBackupQuiz`, `ReserveOrRegisterLightningAddress`, `UpdateProfileMetadata`, and `SendNip57Zap` bit-for-bit against Rust `AppRuntime`. |

---

## 5. Independent Multi-Role Review & Open Risks Handoff

All 10 `security-auditor` findings (`SEC-P4S5-01`..`SEC-P4S5-10`) remain preserved across the **2026-12-19 Batch 1 Amendment**. Route Batch 1 updates for parallel verification via `coordinator`:

- **`security-auditor`:** Verify Batch 1 preserves `SEC-P4S5-01`..`SEC-P4S5-10` verbatim — specifically dual server-pinned LNURL signers (`platform_lnurl_nostr_pubkey` + community `authoritative_lnurl_nostr_pubkey`, zero client override), Shop PIN + 72h `payoutTargetChangedRecently` on Kijiji <-> Alias <-> BYO switches, Automatic Safe Fallback integrity, `NEG-01` restricted-channel Zap comment stripping, `NEG-09` Decision A2 gate, and `NEG-19` neutral platform hygiene.
- **`design`:** Confirm visual ergonomics and copy clarity for **"Permanent Kijiji Address (always yours)"** vs **"Community Alias (via `<Community>`)"** vs **"Custom Address (BYO)"** in `ProfilesSettingsSheet`, calm auto-fallback notification banner, Townsquare 1-tap `⚡` Quick-Zap feedback, and compact Zap Sheet (`21`/`100`/`500`/custom + `<= 140` char comment) across `320x640`, Desktop, and Urdu RTL (`LTR` islands on `lud16` & `npub`).
- **`qa-strategist`:** Confirm extended `NEG-01`/`03`/`05`/`06`/`08`/`09`/`13`/`15`/`19` test vectors covering Permanent Kijiji default provisioning, dual-active optional Community Alias, automatic safe fallback, Shop 72h toggle notice, and 1-tap Quick-Zap / Zap Sheet interaction contracts.
- **`deploy-ops`:** Confirm `RelayServerConfig` pins `platform_lnurl_nostr_pubkey` alongside optional Mode A/B community `authoritative_lnurl_nostr_pubkey`, Mode B `Caddy` path split (`/.well-known/lnurlp/*`, `/lnurlp/*`, `/lnurlpay/*` -> Breez upstream; `/`, `/api/v1/handles/*`, `/.well-known/nostr.json` -> `relay-server`, loopback reverse-proxy XFF trust), and Mode A self-hosted LNURL container resource envelope on `$5–$10/mo` BYOR nodes.

**Known Residual Trade-Offs (Transparently Documented):**
1. **External LNURL Payment-Timing Metadata (Permanent Kijiji Address & Mode B Alias):** Because the Permanent Kijiji Platform Address (and optional Mode B Breez-managed Community Alias) routes through an external LNURL server rather than a community's self-hosted Mode A LNURL daemon, that external LNURL operator observes lightning invoice amounts, timestamps, and the recipient's `lud16` handle (mitigated by stripping private channel tags & hiding/forcing empty zap comments on restricted channels, and eliminable for communities and members opting into a Mode A self-hosted Community Alias).
2. **Offline Recipient Delay on Path 1 (when `LUD-21` omits `9735`):** If an external LNURL server's `LUD-21` endpoint returns only `{ settled, preimage }` without the signed `kind: 9735` JSON, community-wide Zap tally updates wait until the recipient's Spark wallet next comes online (while the sender immediately gets local settlement confirmation). Communities wanting `< 1s` offline-recipient Zap Receipts can offer an optional Mode A self-hosted Community Alias.
