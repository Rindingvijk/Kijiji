# Phase 4 Finetune Round 2 Architecture Contract: Nostr `kind: 30402` Market Listings, Interoperable NIP-17 DM Payment Requests & Zero-Dependency Scannable QR

- **Document Status:** `Phase 4 Architecture Contract (Security-Hardened — SEC-FT2-01..SEC-FT2-06 Closed Verbatim; Pending QA/Code-Review & Human Tier-1 Sign-Off)`
- **Owner Role:** `architect` (Exclusive Write Path: `docs/architecture/NOSTR_MARKET_LISTINGS_30402.md`)
- **Date:** `2026-12-14`
- **Aligned Accepted ADRs:**
  - [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md) (Flutter + Shared Rust Core, Replaceable `AppRuntimeFacade`, Zero Web Seed Custody, Reproducible FOSS APK)
  - [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md) (`breez-sdk-spark` behind `WalletPaymentPort`, `rust-nostr`, Bitcoin-Only Hygiene, `ClockPort` Timer Isolation)
  - [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md) (Rust `Axum` + `sqlx` Community Relay + Embedded Blossom, `NIP-42` `REQ`+`EVENT`, `NIP-29` `h`+`d`-tag ACL, Zero Cross-Language Policy Drift)
  - [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) (EXIF Stripping, R3.3 16-Class Telemetry Redaction, Zero-Flake Offline CI)
- **Upstream Baselines:**
  - [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](BOUNDED_CONTEXTS_AND_TIER_MAP.md) (`BC-01`–`BC-08`, `DAG-01`–`DAG-05`, Blast-Radius Tiers 1–3)
  - [`docs/architecture/LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md`](LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md) (`ProfileSlot` Personal/Shop Custody & `SEC-P4S5-CODE-03`)
  - [`docs/design/FINETUNE_ROUND_2_UX_SPEC.md`](../design/FINETUNE_ROUND_2_UX_SPEC.md) (Finetune Round 2 UX & Widget Key Inventory — aligned verbatim)
  - [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) (Pillars R3.1–R3.8)

---

## 0. Executive Summary & End-to-End Flow

Phase 4 Finetune Round 2 upgrades five end-to-end community commerce & custody capabilities **strictly within Accepted ADRs (`ADR-0002`–`ADR-0005`)**, closing all pre-code `security-auditor` findings (`SEC-FT2-01` through `SEC-FT2-06`) verbatim with **zero new Cargo crates** (reusing existing `bech32 = "0.11"` in `adapter-wallet-spark`), **zero new Dart pub packages**, **zero SQL schema migrations**, and **zero new Tier-1 files** beyond the 5 explicit Tier-1 files in §5:

1. **Real Signed Nostr `kind: 30402` (NIP-99) Market Listings:** Replaces in-memory mock market publishing with BIP-340 Schnorr-signed, `NIP-70`-protected (exact single `["-"]` of length `1`) `kind: 30402` events authored inside Rust `AppRuntime`, projected over a new **9th production C-ABI FFI export** (`pca_runtime_query_market_listings_json`), and persisted with canonical **parameterized replaceability on `(pubkey, kind = 30402, d-tag)`** inside `services/relay-server` (with fail-closed multi-filter `#d` handling and a `ClockPort`-driven volatile `merchant_promo_broadcasts_24h` Decision A5 spam guard).
2. **Content-Addressed Photo Previews (`blossom://<64-hex-sha256>`):** Keeps Nostr events lean (`< 2 KiB`) and strictly bounded by storing EXIF-stripped local preview owned byte copies in a volatile, zeroized RAM display cache (`<= 32` entries AND `<= 16 MiB` total bytes) keyed by SHA-256 digest until Slice 6 live Embedded Blossom HTTP upload activates—failing closed if `community_blossom_origin` is `None` for any `https://` image URL and strictly requiring `/blossom/<64-lower-hex>`.
3. **Interoperable Anti-Spoofed NIP-17 DM Payment Requests:** Reuses existing `RuntimeCommand::SendPrivateDm` (`protocol: "nip17"`) via primary flow `BitcoinAmountSheet` -> `Send Request via DM` -> `dm_payment_request_picker` using a clean 3-line human-readable format with standard `lightning:<bolt11>` URIs; both Rust (`bech32 = "0.11"`) and Dart (`dm_payment_request_parser.dart`) emit and unconditionally verify **real BIP-173 Bech32 polymod checksums** (zero test-only bypasses), reject `> 1` invoice tokens fail-closed, cross-check explicit BOLT11 HRP sats against `amount_sats` in Rust (`WalletPaymentTargetMismatch`), render `Key('dm_payment_request_mismatch_warning_<id>')` on free-text/BiDi spoofing, and route `Pay Now` through `BitcoinAmountSheet`.
4. **Zero-Dependency Pure-Dart ISO/IEC 18004 QR Matrix Encoder:** Replaces placeholder `Icons.qr_code_2` glyphs across Receive (Static LN Address, Lightning Invoice, On-Chain L1) and Shop POS / 2nd-Screen Customer Display with crisp, real-phone-scannable QR codes without touching `pubspec.yaml`.
5. **External Lightning Address Revert (`ResetToCommunityLightningAddress`):** Adds `prior_community_handle: Option<String>` on `BoundLightningAddressRecord` and `RuntimeCommand::ResetToCommunityLightningAddress { slot }` inside already-authorized Tier-1 files (`0` new Tier-1 files, `0` new FFI exports), enforcing native vault, Shop provisioning, Decision A2, Shop Spend PIN, and the 72-hour Shop anti-swap notice, while bringing `FakeAppRuntimeFacade` `lud16` validation to full parity with Rust `validate_lud16_format`.

```mermaid
flowchart LR
    UI["Tier 3: Flutter Market / DM / QR / Settings UI\n(ZERO dart:ffi or lib/core/security)"]
    App["Tier 2: AppRuntimeFacade +\ndm_payment_request_parser.dart (BIP-173) +\nOwned-Copy Zeroized RAM Photo Cache"]
    FFI["Tier 1: crates/app-runtime\nPublishMarketListing +\nResetToCommunityLightningAddress +\npca_runtime_query_market_listings_json"]
    Core["Tier 1: crates/core-protocol-engine\nvalidate_market_listing_30402 +\nNIP-70 Firewall + Zero-GPS"]
    Sync["Tier 2: adapter-relay-sync\nAppRuntimeRelaySyncBridge (NIP-42 WS)"]
    Relay["Tier 2: services/relay-server/src/ws_transport\nhandle_parameterized_replaceable_30402 +\nClockPort Promo Guard (0 migrations)"]

    UI --> App
    App --> FFI
    FFI --> Core
    FFI --> Sync
    Sync --> Relay
    Relay --> Core
```

---

## 1. Nostr `kind: 30402` (NIP-99 Classified Listing) Event Schema & Security Invariants

### 1.1 Exact Signed BIP-340 Event Envelope

Every `RuntimeCommand::PublishMarketListing` emits a real SHA-256 NIP-01 ID and BIP-340 Schnorr signature computed inside `SeparatedKeyVault::sign_nostr_event_with_aux` using authoritative `ClockPort` (`self.security.now_unix()`) and `EntropyPort`:

```json
{
  "id": "<64-char-lower-hex-nip01-sha256>",
  "pubkey": "<64-char-lower-hex-active-vault-pubkey>",
  "created_at": 1700000120,
  "kind": 30402,
  "tags": [
    ["-"],
    ["d", "lst_a1b2c3d4e5f60718"],
    ["listing_type", "member_p2p"],
    ["title", "Fresh Hass Avocados (6 pcs)"],
    ["summary", "Picked this morning at Kimbo Stall #4. Instant sats accepted."],
    ["price", "300", "KES"],
    ["sats", "3000"],
    ["t", "Food & Groceries"],
    ["discount", "-10% Sats Deal"],
    ["image", "blossom://4f8c9a...<64-char-lower-hex-sha256>"]
  ],
  "content": "Picked this morning at Kimbo Stall #4. Instant sats accepted.",
  "sig": "<128-char-lower-hex-bip340-schnorr-sig>"
}
```

### 1.2 Tag Specification (Required & Optional)

| Tag | Presence | Exact Wire Format | Validation & Protocol Role |
|---|---|---|---|
| `["-"]` | **Required (exact 1)** | `["-"]` | Mandatory **NIP-70 community-protected marker** (`SEC-FT2-02`). `validate_market_listing_30402` MUST verify exact `["-"]` tag count `== 1` **AND** exact tag array length `== 1` (explicitly rejecting `["-", "junk"]` or duplicate `["-"]` tags). Also enforced by `validate_outbound_scope` (`crates/core-protocol-engine/src/scope_firewall.rs`): **MUST NEVER** cross the Dual-Scope Firewall onto `RelayScope::PublicInternational` (`RELAY_SCOPE_LEAK_BLOCKED`, `NEG-01`). |
| `["d", listing_id]` | **Required (exact 1)** | `["d", "<slug>"]` | NIP-01/NIP-99 parameterized replaceable identifier. Strict ASCII `[a-z0-9_-]`, length `1..=64` (lowercase normalized). If omitted by caller on initial publish, Rust generates `lst_<16-lower-hex>` from `EntropyPort`. Updating an existing listing reuses the exact `listing_id`. |
| `["listing_type", type]` | **Required (exact 1)** | `["listing_type", "member_p2p"]` *(default)* or `"verified_merchant_discount"` | Mandatory discriminator required by existing `validate_nip99_marketplace_event` (`crates/core-protocol-engine/src/commerce.rs:88`) and `services/relay-server/src/ws_transport/mod.rs:1953`. `PublishMarketListing` emits `"member_p2p"` so any admitted member or shop vault publishes cleanly without weakening Decision A1/A5 gates on `"verified_merchant_discount"` (`NEG-08`/`NEG-11`). |
| `["title", title]` | **Required (exact 1)** | `["title", "<plain-text>"]` | Trimmed non-empty `1..=80` Unicode scalar chars. Zero HTML/script, zero `<`/`>`, zero ASCII control chars, zero BiDi/zero-width chars, zero GPS patterns. |
| `["summary", description]` | **Required (exact 1)** | `["summary", "<plain-text>"]` | Trimmed plain-text summary `0..=500` Unicode scalar chars (matches `content`). Same HTML/BiDi/control/GPS hygiene (`\n` allowed). |
| `["price", amount_str, currency]` | **Required (exact 1)** | `["price", "<decimal-or-int>", "<CUR>"]` | Standard NIP-99 price tuple. `amount_str` matches `^[1-9][0-9]{0,11}(\.[0-9]{1,2})?$`; `currency` is strictly 3 uppercase ASCII letters (`^[A-Z]{3}$`, e.g. `"KES"`, `"USD"`, `"PKR"`) OR `"SAT"`. When `currency == "SAT"` (or when fiat rate is suppressed `> 24h`), `amount_str` MUST equal `price_sats.to_string()`. |
| `["sats", price_sats_str]` | **Required (exact 1)** | `["sats", "<u64>"]` | Authoritative integer satoshi price (`1 <= price_sats <= 100_000_000`, i.e., `1 sat ..= 1 BTC`). Protects buyers from stale fiat conversion drift. |
| `["t", category]` | **Optional (`0..=1`)** | `["t", "<allowlisted-category>"]` | Omitted when `None`/empty; otherwise MUST match the strict 6-item allowlist verbatim: `Food & Groceries`, `Goods`, `Services`, `Crafts`, `Electronics`, `Other`. *(Tier-2 Flutter UI maps legacy Slice 4 fixture labels: `Produce`/`Pantry` -> `Food & Groceries`, `Craft` -> `Crafts`, `Services` -> `Services`.)* |
| `["discount", discount_label]` | **Optional (`0..=1`)** | `["discount", "<label>"]` | Omitted when `None`/empty; otherwise `1..=28` Unicode scalar chars, zero HTML/script/`<`/`>`/BiDi/control/GPS. **Anti-Impersonation (`SEC-FT2-05`):** When `listing_type == "member_p2p"`, MUST reject reserved trust keywords (`verified`, `official`, `steward`, `admin`, `moderator`, case-insensitive) fail-closed (`MarketplaceListingTypeInvalid`). **Visual Trust Boundary:** **Sun-Gold `#F9C53D`** is reserved strictly for Verified Merchant badges and `listing_type == "verified_merchant_discount"` offers; UI MUST derive `"Verified Merchant"` badges strictly from the `NIP-43` roster and style `member_p2p` discount pills in neutral non-privileged Warm Paper (`#F7F1E8`) / Espresso ink (`#5D4B43`). |
| `["image", safe_image_ref]` | **Optional (`0..=1`)** | `["image", "<blossom-uri-or-https>"]` | Omitted when `None`/empty; otherwise strictly validated per §1.4 below (`<= 256` bytes). |
| `content` | **Required (string)** | Plain text `0..=500` chars | Full sanitized plain-text description (`0..=500` Unicode scalar chars; zero HTML/script/`<`/`>`, zero control chars except `\n`, zero BiDi/zero-width, zero GPS). |

### 1.3 Fail-Closed Validation Rules & Error Taxonomy (Zero Cross-Language Drift)

A single zero-I/O pure validator **`validate_market_listing_30402`** in **`crates/core-protocol-engine/src/commerce.rs`** is invoked identically by **both** `crates/app-runtime` (pre-sign) and `services/relay-server` (ingest):

1. **NIP-70 Tag Strictness (`SEC-FT2-02`) & Title / Description / Discount Bounds (`SEC-FT2-05`):**
   - Exact `["-"]` tag count `== 1` **AND** exact tag array length `== 1` (reject `["-", "junk"]`, extra elements, or duplicate `["-"]` tags fail-closed with `ErrorCode::RelayScopeLeakBlocked` / `ErrorCode::MarketplaceListingTypeInvalid`).
   - `title.trim()` length `1..=80` Unicode scalar chars (rejects empty/whitespace-only and `> 80`).
   - `description` / `summary` / `content` length `0..=500` Unicode scalar chars.
   - `discount_label` (when present) length `1..=28` Unicode scalar chars.
   - **Anti-Impersonation on `member_p2p` Discount Badges (`SEC-FT2-05`):** When `listing_type == "member_p2p"`, reject `discount_label` fail-closed (`ErrorCode::MarketplaceListingTypeInvalid`) if its lowercase text contains any reserved trust/governance keyword: `verified`, `official`, `steward`, `admin`, or `moderator` (case-insensitive). In Flutter presentation (`market_tab.dart`), reserve **Sun-Gold `#F9C53D`** strictly for Verified Merchant badges and `listing_type == "verified_merchant_discount"` offers—never for `member_p2p` optional free-text discount pills.
2. **Numeric & Currency Bounds:**
   - `price_sats` strictly `1..=100_000_000` (`0` and `> 100_000_000` rejected).
   - `currency`: exact `3` ASCII uppercase letters (`A..=Z`) or `"SAT"` (note: `"SAT"` itself satisfies `3` ASCII uppercase letters; reject numeric/symbol/lowercase codes).
   - `price_amount_str`: strict decimal/integer `^[1-9][0-9]{0,11}(\.[0-9]{1,2})?$` (no leading zeros like `05`, no negative signs, no NaN/Inf/scientific notation).
3. **HTML, Script & Complete BiDi/Invisible Control Hygiene (`SEC-FT2-04`):**
   - Rejects `reject_raw_html_or_script(...)` **AND** any raw `<` or `>` character across `title`, `description`, `summary`, `content`, `discount`, `category`, `d`, `image`, and `location` tags.
   - Rejects everything caught by `has_forbidden_control_or_bidi` (`0x00..=0x1F` except `\n` in `summary`/`content`, `0x7F`, `U+202A..=U+202E`, `U+2066..=U+2069`, `U+200B..=U+200F`, `U+FEFF`) **AND explicitly rejects `U+061C` (Arabic Letter Mark), `U+2060` (Word Joiner), and `U+00AD` (Soft Hyphen)** across all validated listing fields.
4. **Tightened Zero-GPS Enforcement (`NEG-05`):**
   - Rejects **ANY `["g", ...]` geohash tag of ANY length** (including `1..=3` char coarse geohashes, tightening `enforce_zero_gps_on_event` for `kind: 30402`).
   - Rejects **ANY `["location", ...]` tag** containing lat/lon decimal coordinates, `geo:`, `maps.google.com`, `openstreetmap.org`, or failing HTML/BiDi hygiene (`PublishMarketListing` never emits `g` or `location` tags).
   - Runs `core_redaction::contains_gps_pattern` across `content` and every tag value -> fails closed with `ErrorCode::ZeroGpsViolation`.
5. **Author Vault Binding (`SEC-P4S5-CODE-03`):**
   - `slot: Some(ProfileSlot::Shop)` signs **strictly** via `shop_vault` (`sign_and_validate_egress_event_for_slot(ProfileSlot::Shop, ...)`), failing closed with `ErrorCode::KeystoreUnavailable` if `shop_vault` is unprovisioned or on Web (**never** silently falling back to Personal `nsec`).
   - `slot: Some(ProfileSlot::Personal)` signs strictly via Personal `vault`.
   - `slot: None` deterministically selects `ProfileSlot::Shop` if `self.security.has_loaded_shop_vault()`, else `ProfileSlot::Personal`; still fails closed with `ErrorCode::KeystoreUnavailable` when no active vault is loaded or on Web (`kIsWeb`).
6. **Volatile State Zeroization:**
   - Every string in `RuntimeCommand::PublishMarketListing` is zeroized immediately after dispatch in `execute_command` and redacted in `fmt::Debug` (`<REDACTED_LISTING_FIELD>` — `DAG-05` / R3.3).
   - `AppRuntime::market_listings` is unconditionally zeroized (including inner `NostrEventEnvelope` via `zeroize_envelope`, poisoned-lock safe) in **both** `wipe_all_volatile_state()` (`LockAndWipeSession`) and `impl Drop for AppRuntime`.
7. **Canonical Error Code Mapping (Zero `crates/core-types` Changes):**
   - Schema / title / description / price / currency / category / discount (including `member_p2p` reserved-keyword impersonation) / image / HTML / BiDi violation -> `ErrorCode::MarketplaceListingTypeInvalid` (with static non-PII `safe_detail`).
   - GPS / geohash / coordinate URL violation -> `ErrorCode::ZeroGpsViolation`.
   - Missing vault / unprovisioned Shop vault / Web surface -> `ErrorCode::KeystoreUnavailable`.
   - Scope firewall / missing or malformed `["-"]` -> `ErrorCode::RelayScopeLeakBlocked`.

### 1.4 Content-Addressed Photo Reference (`["image", safe_image_ref]`) & Slice 6 Blossom Path (`SEC-FT2-04`)

To keep Nostr events deterministic, lean (`< 2 KiB`, well under the relay's `64 KiB` `MAX_WS_FRAME_BYTES` cap), and protected against XSS/SSRF/tracking pixels:

- **Strictly Permitted `safe_image_ref` Forms (`validate_market_listing_image_ref`, `<= 256` bytes, zero whitespace/control/BiDi/`U+061C`/`U+2060`/`U+00AD`/`@`/`#`/`\`/`?`):**
  1. **Content-Addressed Local/Pending Blossom Ref:** `blossom://<64-char-lower-hex-sha256>` (exact length `74` bytes, verified via `is_canonical_hex64`).
  2. **Community-Pinned Live Blossom HTTPS URL (`SEC-FT2-04` Fail-Closed Pinning):** `https://<community-blossom-host>/blossom/<64-char-lower-hex-sha256>`:
     - **MUST fail closed** if `community_blossom_origin` is **`None`** for **any** `https://` URL (never silently permitting unpinned HTTPS origins!).
     - MUST pass `validate_public_https_url` (lowercase `https://`, port `443` only, public FQDN, no IP literals/localhost/`.local`/`.internal`/`.arpa`/`.lan`/`.home`/`xn--`).
     - MUST match the validated `community_blossom_origin` host **verbatim** (exact lowercase host equality) **AND** have the strict path **`/blossom/<64-char-lower-hex-sha256>`** (`is_canonical_hex64`) with **zero** `?`, `#`, `\`, `@`, whitespace, or path traversal (`..`, `//`, `%`-encoded segments).
- **Unconditionally Rejected (Fail-Closed):**
  - Raw base64 / `data:` URIs (`data:image/png;base64,...`, `data:text/html,...`), `javascript:`, `file://`, `http://`, `blob:`, `ftp://`, any `https://` URL when `community_blossom_origin` is `None`, external third-party hosts, non-`/blossom/<64hex>` paths, query parameters, fragments, backslashes, embedded `@`, and traversal segments.
- **Local Preview Photo Lifecycle & RAM Buffer Zeroization (`SEC-FT2-04`, Finetune Round 2 -> Slice 6 Seamless Activation):**
  1. User picks a product photo -> Flutter Tier-2 `sanitizePickedImageBytes` (`apps/client_flutter/lib/application/image_picker_service.dart`) enforces `<= 2 MiB`, magic-byte allowlist (`image/jpeg`, `image/png`, `image/webp`), and strict rendering-allowlist EXIF/GPS/XMP/IPTC stripping.
  2. A compact zero-dependency **pure-Dart FIPS 180-4 `sha256Hex(Uint8List)`** helper (~65 LOC inside `image_picker_service.dart`, verified against standard NIST SHA-256 vectors—zero `package:crypto` addition to `pubspec.yaml`!) hashes the **stripped** bytes to `<sha256>`.
  3. **Owned-Copy Bounded Volatile RAM Cache (`AppRuntimeFacade` & `MarketAddProductSheet`):**
     - `AppRuntimeFacade` maintains a volatile RAM-only cache (`Map<String, Uint8List>` keyed by `<sha256>`) strictly bounded by **BOTH `<= 32` entries AND `<= 16 MiB` total cached bytes** (FIFO eviction when either bound would be exceeded; **zero bytes written to `IndexedDB`/`localStorage` on Web** per `DAG-04`).
     - Both `MarketAddProductSheet` (draft photo preview state) and `AppRuntimeFacade`'s photo cache MUST store **owned copies** (`Uint8List.fromList(...)`) so buffer zeroization cannot alias or corrupt external references and external callers cannot retain live views into evicted cache slots.
     - Every evicted, overwritten, removed (`Remove Photo`), widget-disposed (`MarketAddProductSheet.dispose()`), session-wiped (`lockAndWipeWebSession()`), or facade-disposed (`dispose()`) buffer MUST be **unconditionally zeroized** via `AppRuntimeFacade.zeroizeByteBuffer(...)`.
     - `AppRuntimeFacade` exposes **`int get cachedListingPhotoCount`** (and byte-budget accounting) so deterministic unit/widget tests can directly assert FIFO eviction, byte caps, and buffer zeroization.
  4. Only the 74-byte `blossom://<sha256>` string is passed to `PublishMarketListing` and embedded in `["image", "blossom://<sha256>"]`.
  5. **Slice 6 Live Blossom Upgrade:** When live Embedded Blossom HTTP upload (`PUT /blossom/upload`, `X-Blossom-Class: B-1`, single-use `NIP-98`/`BUD-11` auth) activates in Slice 6, the client uploads the exact same EXIF-stripped bytes (yielding the identical `<sha256>`!) and resolves `blossom://<sha256>` directly against `GET <active_community.blossom_url>/blossom/<sha256>`—requiring **zero `kind: 30402` schema changes**.

---

## 2. Rust `app-runtime`, C-ABI FFI & Relay Server Contract

### 2.1 `RuntimeCommand::PublishMarketListing` (`crates/app-runtime/src/lib.rs`)

Wire discriminant under `#[serde(tag = "command", rename_all = "snake_case")]`: `"command": "publish_market_listing"`. Zero caller-supplied clock timestamps (`SEC-P4S1-03`).

```rust
PublishMarketListing {
    /// Optional slug (`1..=64` ASCII `[a-z0-9_-]`) for updating an existing listing.
    /// When `None` or empty, Rust generates `lst_<16-lower-hex>` via `EntropyPort`.
    #[serde(default)]
    listing_id: Option<String>,
    /// Optional explicit vault slot (`"personal"` | `"shop"`).
    /// `Some(Shop)` fails closed (`KEYSTORE_UNAVAILABLE`) if Shop vault is not provisioned.
    /// `None` uses `Shop` if provisioned, else `Personal` (fails closed if unloaded/Web).
    #[serde(default)]
    slot: Option<ProfileSlot>,
    title: String,
    #[serde(default)]
    description: String,
    price_sats: u64,
    #[serde(default)]
    price_amount_str: Option<String>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    discount_label: Option<String>,
    #[serde(default)]
    image_ref: Option<String>,
},
```

- **Execution Behavior:**
  1. Resolve signing `ProfileSlot` and verify active native vault (fail-closed `KEYSTORE_UNAVAILABLE` if unloaded or Web).
  2. Read active community (`active_comm.community_id`, `active_comm.blossom_url`).
  3. Normalize `listing_id`, `currency` (default `"SAT"`), `price_amount_str` (default `price_sats.to_string()`), optional `category`, `discount_label`, and `image_ref`.
  4. Construct candidate tags (`["-"]`, `["d", listing_id]`, `["listing_type", "member_p2p"]`, `["title", title]`, `["summary", description]`, `["price", price_amount_str, currency]`, `["sats", price_sats_str]`, plus optional `["t", category]`, `["discount", discount_label]`, `["image", image_ref]`) and validate via `validate_market_listing_30402(..., Some(&active_comm.blossom_url), trace_id)` **before** signing.
  5. Sign via `self.security.sign_and_validate_egress_event_for_slot(slot, RelayScope::LocalCommunity, RelayScope::LocalCommunity, &[], 30402, tags, description, self.entropy.as_ref(), trace_id)`.
  6. Upsert into volatile `self.market_listings: Mutex<Vec<MarketListingDto>>`, replacing any existing entry with matching `(community_id, author_pubkey, listing_id)` (zeroizing replaced entry strings before drop).
  7. Return `RuntimeCommandResponse::Ok { message: serde_json::to_string(&dto)? }`.
  8. Unconditionally zeroize all command `String` inputs before returning from `execute_command`.

### 2.1b External Lightning Address Revert Contract (`SEC-FT2-03` — Zero New Tier-1 Files!)

Supports `Settings -> Advanced Wallet Settings -> Switch Back to App Wallet` (`FINETUNE_ROUND_2_UX_SPEC.md` §5.C) strictly inside already-authorized Tier-1 files (`crates/adapter-wallet-spark/src/lib.rs` and `crates/app-runtime/src/lib.rs`) with **zero new Tier-1 files** and **zero new FFI exports**:

1. **Wallet Adapter State & Revert Method (`crates/adapter-wallet-spark/src/lib.rs` — Tier 1, already in scope):**
   - Extend `BoundLightningAddressRecord` (lines 47–57) with:
     ```rust
     #[serde(default, skip_serializing_if = "Option::is_none")]
     pub prior_community_handle: Option<String>,
     ```
   - `reserve_lightning_handle(...)` sets `prior_community_handle: Some(norm_handle.clone())`.
   - `set_byo_lightning_address(...)` **preserves** the slot's existing `prior_community_handle` (or promotes the prior record's `handle` if the prior state was `ActiveSparkBound` or `ReservedPendingBackup`) across BYO overrides.
   - `SparkWalletAdapter::wipe_session_state()` unconditionally zeroizes `prior_community_handle` (when `Some`) alongside `handle`, `domain`, and `lud16`.
   - Add **`SparkWalletAdapter::reset_to_community_lightning_address(slot, community_domain, mode, backup_state, now_unix, trace_id) -> Result<BoundLightningAddressRecord, DomainError>`**:
     - Enforces `require_wallet_backup_active(backup_state, trace_id)?`, `now_unix > 0`, and `is_valid_public_fqdn(&domain_lower)`.
     - **When `prior_community_handle` is `Some(prior_h)`** (re-validated via `normalize_and_validate_handle`): restores `BoundLightningAddressRecord` with `state: LightningAddressState::ActiveSparkBound`, `handle: prior_h.clone()`, `domain: domain_lower`, `lud16: format!("{prior_h}@{domain_lower}")`, `address_rail_mode: mode`, `reserved_until_unix: None`, `updated_at_unix: now_unix`, `prior_community_handle: Some(prior_h)`, and stamps **`payout_target_changed_at_unix: Some(now_unix)`** when `slot == ProfileSlot::Shop` (enforcing the mandatory **72-hour anti-swap notice** on Shop payout reverts!).
     - **When `prior_community_handle` is `None`:** transitions cleanly to **`LightningAddressState::Unclaimed`** (`lud16 = None` in `ProfileSlotSnapshotDto` / `handle = None`) while still recording `payout_target_changed_at_unix = Some(now_unix)` on `ProfileSlot::Shop` so reverting a Shop BYO address to `Unclaimed` can never erase the 72-hour anti-swap notice!
2. **Runtime Command (`crates/app-runtime/src/lib.rs` — Tier 1, already in scope):**
   - Wire discriminant under `RuntimeCommand`: `"command": "reset_to_community_lightning_address"`:
     ```rust
     ResetToCommunityLightningAddress {
         slot: ProfileSlot,
     },
     ```
   - **Fail-Closed Preconditions (Strict Execution Order):**
     1. `self.security.guard_native_loaded_vault(trace_id)?` (`ErrorCode::KeystoreUnavailable` on Web or unloaded vault).
     2. If `slot == ProfileSlot::Shop && !self.security.has_loaded_shop_vault()` -> fail closed with `ErrorCode::KeystoreUnavailable`.
     3. Decision A2 gate: `self.security.slot_backup_state(slot) == WalletBackupState::Active` (else `ErrorCode::WalletBackupRequired`).
     4. Shop owner PIN gate: when `slot == ProfileSlot::Shop`, enforce **`self.security.guard_slot_spend_pin(ProfileSlot::Shop, trace_id)?`** (else `ErrorCode::PinLockedCooldown`).
   - Calls `self.wallet_for_slot(slot).reset_to_community_lightning_address(slot, &active_comm.lnurl_domain, active_comm.address_rail_mode, backup_state, now, trace_id)`.
   - Syncs `self.profiles` for `slot`: when restored to `ActiveSparkBound`, updates `name`, `lud16 = Some(rec.lud16)`, and `nip05 = Some(rec.lud16)`; when transitioned to `Unclaimed`, clears `lud16 = None` and `nip05 = None`.
   - Stamps `payout_target_changed_at_unix = Some(now)` on `ProfileSlot::Shop` (`payout_target_changed_recently == true` for 72h).
   - Returns structured JSON (`slot`, `handle`, `domain`, `lud16`, `state`, `address_rail_mode`, `payout_target_changed_at_unix`, `payout_target_changed_recently`).
3. **Flutter Tier-2 Facade & `FakeAppRuntimeFacade` Parity (`SEC-FT2-03`):**
   - Expose **`ProfileOperationResult resetToCommunityLightningAddress({required bool isShop})`** across **`AppRuntimeFacade`**, **`FakeAppRuntimeFacade`**, and **`RustFfiRuntimeFacade`** (routed through existing `pca_runtime_dispatch_json` — `0` new FFI exports!).
   - Tighten **`FakeAppRuntimeFacade`** `lud16` format validation in `setCustomByoLightningAddress` to match Rust `validate_lud16_format` (`crates/core-protocol-engine/src/handles_and_profiles.rs:279-314, 442-485`) verbatim: reject `localhost`, `.localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.home`, `xn--` Punycode labels, IPv4/IPv6 literals, `..`, and leading/trailing `.` or `-` in username or domain labels!

### 2.2 `MarketListingDto` (`crates/app-runtime/src/queries/mod.rs` — Tier 2)

```rust
/// Read-only NIP-99 (`kind: 30402`) Community Market Listing DTO projected over C-ABI FFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketListingDto {
    pub id: String,
    pub listing_id: String,
    pub author_pubkey: String,
    pub author_slot: ProfileSlot,
    pub community_id: String,
    pub listing_type: ListingType,
    pub title: String,
    pub description: String,
    pub price_sats: u64,
    pub price_amount_str: String,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discount_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    pub created_at_unix: i64,
    pub event: NostrEventEnvelope,
}
```

`AppRuntime::query_market_listings(&self) -> Vec<MarketListingDto>` returns all listings for the currently active `community_id`, ordered newest-first (`created_at_unix DESC, id ASC`).

### 2.3 9th Production C-ABI Export (`crates/app-runtime/src/ffi_cabi.rs`) & `justfile`

```rust
#[derive(Serialize)]
struct MarketListingsResponseJson {
    status: &'static str,
    listings: Vec<MarketListingDto>,
}

/// Projects read-only active-community NIP-99 (`kind: 30402`) Market Listings:
/// `{"status":"ok","listings":[...]}`.
///
/// # Safety
/// `handle` must be a live `PcaRuntimeHandle` and `trace_utf8` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pca_runtime_query_market_listings_json(
    handle: *mut PcaRuntimeHandle,
    trace_utf8: *const c_char,
) -> *mut c_char
```

- Follows identical `ffi_cabi.rs` safety guarantees: `catch_unwind`, null-handle fails closed with `ErrorCode::KeystoreUnavailable`, direct typed serialization (zero `serde_json::Value` copies), zeroized intermediate buffers via `json_to_cstr`, caller frees via `pca_runtime_free_string`.
- **`justfile` (`check-prod-ffi-exports`):** Append `'pca_runtime_query_market_listings_json'` to the `required` symbol array (**9 required production symbols**; **0** test-harness symbols in default-feature production `cdylib`).

### 2.4 `services/relay-server` Audit & Minimal Tier-2 Changes (`ws_transport/mod.rs`)

> **Codebase Audit Note:** `services/relay-server/src/storage.rs` does not exist; all SQLite WAL eventstore, WS `REQ`/`EVENT` handling, and Embedded Blossom logic live in **`services/relay-server/src/ws_transport/mod.rs`** (Tier 2) backed by `migrations/relay_sqlite/0001_initial_schema.sql`.

**Already Implemented in `ws_transport/mod.rs`:**
- Mandatory `NIP-70` `["-"]` via `validate_outbound_scope` (line 1904) and real BIP-340 verification via `verify_nostr_event_signature` (line 1911).
- `validate_nip99_marketplace_event` wired for `kind: 30402 | 30403` (lines 1953–2052), admitting `listing_type = "member_p2p"` for all active members and enforcing Decision A1/A5 for `"verified_merchant_discount"`.
- `REQ` SQL WHERE pushdown for `kinds: [30402]` and `authors: [...]` (lines 1644–1663).

**Exact 3 Minimal Fixes Required in `services/relay-server/src/ws_transport/mod.rs` (Tier 2 — ZERO `migrations/**` Changes, `SEC-FT2-02` Closed Verbatim):**

1. **Add Atomic Parameterized Replaceability Handler (`handle_parameterized_replaceable_30402`):**
   - Currently `kind: 30402` falls through to `INSERT OR IGNORE` (line 2094), leaving superseded revisions in `nostr_events`.
   - Model `handle_parameterized_replaceable_30402` directly on `handle_replaceable_kind0` (lines 3149–3359):
     - Enforce `validate_market_listing_30402` (strict full schema for `listing_type == "member_p2p"`, exact `["-"]` count `== 1` & length `== 1`, and strict Zero-GPS / HTML / BiDi+`U+061C`+`U+2060`+`U+00AD` / `image` pinning / single-`d`-tag hygiene on all `kind: 30402`, preserving compatibility with existing `NEG-08` minimal `verified_merchant_discount` fixtures that omit catalog `title`/`sats` tags!).
     - When `["d", d_val]` is present (reject `d_tags.len() > 1` fail-closed), open ONE atomic SQLite transaction (`state.pool.begin()`):
       - Explicitly bind **`AND pubkey = ?`** (`authed_pk`) on **BOTH** `SELECT` and `DELETE`:
         - `SELECT id, created_at, tags_json FROM nostr_events WHERE kind = 30402 AND pubkey = ?1` and filter rows whose `"d"` tag equals `d_val`.
       - Pick the canonical existing winner strictly by **`(created_at DESC, id ASC)`** (`best_ts`, `best_id`).
       - Accept ONLY if **`ev.created_at > best_ts || (ev.created_at == best_ts && ev.id < best_id)`** (explicitly rejecting identical `ev.id` as stale/duplicate!); otherwise rollback and reply `["OK", ev.id, false, "duplicate: stale replaceable kind:30402 ignored"]`.
       - `DELETE FROM nostr_events WHERE kind = 30402 AND pubkey = ?1 AND id = ?2` for each superseded matching row ID, compute real `scope = extract_event_channel_scopes(&ev).first().map(|s| (*s).to_string())`, `INSERT` the new event preserving real **`channel_scope`** (`&scope`) and **`expiration_unix`**, `commit()`, emit `["OK", ev.id, true, ""]`, and call **`state.subscriptions.broadcast_authorized_event(&state.config.community_slug, &ev, scope.as_deref())`** (passing `scope.as_deref()`, NEVER `None`!).
2. **Fix `#d` `REQ` Multi-Filter, Empty-`kinds` & NIP-29 Channel ACL Collision (`ws_transport/mod.rs:1292-1380`, `SEC-FT2-02`):**
   - Currently `parse_req_filters` pushes every `#d` filter value into `requested_scopes`, causing `REQ {"kinds": [30402], "#d": ["lst_abc"]}` by a `Neighbor` to fail with `RELAY_CHANNEL_ACL_DENIED`, while also permitting empty filter arrays or mixed-filter `kinds` edge cases.
   - **Fail-Closed `parse_req_filters` Contract:**
     - Require **`!filters.is_empty()`** (fail closed with `ErrorCode::RelayChannelAclDenied` if empty).
     - Parse `"kinds"` across **EVERY** filter object **first**:
       - If `"kinds"` is present on any filter object, reject non-array, empty `"kinds": []`, or any non-`u16` item fail-closed with **`ErrorCode::RelayChannelAclDenied`** (and enforce `MAX_REQ_FILTER_ITEMS` (`256`) with `ErrorCode::RelayRateLimited`).
       - Track **`all_filters_explicit_kinds: bool`** (`true` iff every filter object in `filters` supplied a valid non-empty `"kinds"` array).
     - Enforce **`MAX_REQ_FILTER_ITEMS` (`256`)** cap uniformly across `#h`, `#d`, and `#cohort` arrays (`ErrorCode::RelayRateLimited` on overflow).
     - Collect `#d` values into `raw_d_tags`, then route `raw_d_tags` to `ParsedReqFilter.requested_d_tags` **ONLY** when **`all_filters_explicit_kinds && kinds_acc` is non-empty and completely disjoint from `39000..=39003`**; otherwise push every `raw_d_tags` value into **`requested_scopes`** (ensuring `[{"kinds": [30402], "#d": ["stewards"]}, {}]`, `[{"#d": ["stewards"]}]`, and `[{"kinds": [39000], "#d": ["stewards"]}]` ALL fail closed against `can_read_channel`!).
     - Match `requested_d_tags` against `ev.tag_values("d")` in `ParsedReqFilter::matches_event`.
   - **Untouched Tier-1 `live_revocation.rs` Security Boundary:** `services/relay-server/src/live_revocation.rs` remains **100% untouched** and **100% fail-closed** on live subscription security, channel ACLs, and immediate revocation (`ActiveSubscription` enforces `requested_scopes` and `kinds` atomically under the unified ACL lock), while `requested_d_tags` matching applies cleanly to SQLite backfill `REQ` filtering in `ws_transport/mod.rs`.
3. **Fix Decision A5 `active_discounts` AND `broadcasts_24h` Replaceability Spam Guard (`ws_transport/mod.rs:2005-2052`, `SEC-FT2-02`):**
   - Currently `active_discounts` and `broadcasts_24h` count ALL `kind IN (30402, 30403)` rows for `authed_pk`, which would both (a) cause normal `member_p2p` catalog items or same-`d`-tag updates to falsely block a `VerifiedMerchant`, AND (b) allow a merchant to bypass `MERCHANT_BROADCAST_MAX_PER_24H` by repeatedly replacing the same `d`-tag (since parameterized replaceability deletes the prior SQL row!).
   - **Required Two-Part Fix:**
     - Scope **BOTH** `active_discounts` AND SQL `broadcasts_24h` queries strictly to **`verified_merchant_discount`** rows (excluding `member_p2p` catalog items from both counts, and excluding existing rows with the same `d`-tag as the incoming event from `active_discounts` when evaluating `MERCHANT_MAX_ACTIVE_DISCOUNTS`).
     - Add a **`ClockPort`-driven volatile `merchant_promo_broadcasts_24h: Mutex<HashMap<String, Vec<i64>>>`** on `RelayAppState`:
       - Prune entries older than `86_400`s using `state.clock.now_unix()`.
       - Evaluate **`effective_broadcasts_24h = sql_promo_count.max(volatile_window_count)`** (failing closed to `usize::MAX` if the mutex is poisoned) before passing `effective_broadcasts_24h` to `validate_nip99_marketplace_event`.
       - Record `now` into `merchant_promo_broadcasts_24h[authed_pk]` after every accepted `verified_merchant_discount` `#discounts` promo broadcast commits—guaranteeing that replacing the same `d`-tag can **NEVER** bypass `MERCHANT_BROADCAST_MAX_PER_24H`!

### 2.5 Live Loopback Round-Trip Persistence Test (`crates/adapter-relay-sync` — Tier 2)

`AppRuntimeRelaySyncBridge` (`crates/adapter-relay-sync/src/lib.rs:733`) already provides `connect_loopback_with_signer`, `publish_signed_event`, and `fetch_events`. Add an offline loopback test (`crates/adapter-relay-sync/tests/market_listings_30402_e2e.rs`, Tier 2) proving:
1. In-process Axum `relay-server` (`127.0.0.1:0`, `sqlite::memory:`, `VirtualClock`) + `AppRuntime` vault admitted as member.
2. `PublishMarketListing` emits BIP-340 `kind: 30402` -> published over live `NIP-42` WS -> `OK == true`.
3. `REQ {"kinds": [30402]}` **and** `REQ {"kinds": [30402], "#d": [listing_id]}` return the exact BIP-340 verified event.
4. Advancing `VirtualClock` +10s and publishing an updated price with the **same `listing_id`** -> `OK == true` -> `REQ {"kinds": [30402]}` returns **exactly 1** listing with the updated price (parameterized replaceability proved!).
5. Submitting a stale older `created_at` OR an identical `ev.id` with the same `listing_id` -> `OK == false` (`duplicate: stale replaceable kind:30402 ignored`).
6. `PublicRelayGuard::validate_before_public_publish` rejects the `kind: 30402` event with `RELAY_SCOPE_LEAK_BLOCKED` (`0` frames sent, `NEG-01`).
7. Adversarial `kind: 30402` inputs (missing `["-"]`, `["-", "junk"]`, `<script>`, BiDi `\u202E`/`\u061C`/`\u2060`/`\u00AD`, `["g", "kzf"]`, `data:image/png;base64,...`, `javascript:alert(1)`, unpinned `https://` image URLs, and `member_p2p` `discount` containing `verified`/`official`/`steward`/`admin`/`moderator`) are rejected fail-closed on **both** `AppRuntime` and `relay-server`.
8. Multi-filter `#d` + wildcard / empty-`kinds` `REQ`s fail closed with `RELAY_CHANNEL_ACL_DENIED`, and replacing the same `d`-tag on a `verified_merchant_discount` `#discounts` promo cannot bypass `MERCHANT_BROADCAST_MAX_PER_24H` (`merchant_promo_broadcasts_24h`).

---

## 3. Interoperable NIP-17 DM Payment Request Contract & Anti-Spoofing Invariants (`SEC-FT2-01`)

### 3.1 Canonical Outbound Plaintext Payload, Sender Flow & Real BIP-173 Bech32 Encoding

Sent through the **existing** `RuntimeCommand::SendPrivateDm { recipient_pubkey, content, protocol: "nip17" }` (zero new Nostr kinds or FFI symbols).

**Primary Sender Flow (Aligned with `FINETUNE_ROUND_2_UX_SPEC.md` §6.A.3 & §6.C.1):**
- Primary flow: **`BitcoinAmountSheet`** (Receive -> `Set Amount` -> `Create Request`) -> **`Send Request via DM`** (`Key('receive_send_dm_request_btn')`) -> **`dm_payment_request_picker`** (`Key('dm_payment_request_picker')`).
- Optional shortcut: `PrivateDmsSheet` may also offer a compact shortcut opening `BitcoinAmountSheet(mode: receive)` so both entry points share one unified invoice creation and DM formatting path.

**Canonical Clean 3-Line Outbound DM Wire Payload:**
- **With fiat estimate & optional sanitized note:**
  ```text
  Payment request: <amount_display> (<sats_grouped> sats)
  Note: <sanitized_note>
  lightning:<bolt11>
  ```
- **With fiat estimate, no note (`Note:` line omitted completely):**
  ```text
  Payment request: <amount_display> (<sats_grouped> sats)
  lightning:<bolt11>
  ```
- **When fiat rate is suppressed (`> 24h` Sats-Only safety mode — fiat omitted, `Note:` omitted if empty):**
  ```text
  Payment request: <sats_grouped> sats
  [Note: <sanitized_note>]
  lightning:<bolt11>
  ```

**Sender-Side Rules:**
1. Invoice generation MUST call `facade.createReceiveInvoice(amountSats, memo: sanitizedNote)` (unconditionally enforcing **Decision A2** `WALLET_BACKUP_REQUIRED` and **Web Companion** `KEYSTORE_UNAVAILABLE`).
2. `sanitized_note` is trimmed (`<= 120` chars), stripped of `\r`/`\n`, ASCII control chars, BiDi/invisible chars (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200B..=U+200F`, `U+061C`, `U+2060`, `U+FEFF`, `U+00AD`), `<`/`>`, and any `lightning:` / `lnbc` / `lntb` / `lnbcrt` / `lntbs` substring so notes cannot inject competing payment URIs.

> **Mandatory Unconditional BIP-173 Bech32 Polymod Contract (`SEC-FT2-01` — `crates/adapter-wallet-spark/src/lib.rs:695-698` & `:1088`, Tier 1):**
> 1. **`SparkWalletAdapter::create_receive_invoice` (`crates/adapter-wallet-spark/src/lib.rs:695-698`):**
>    - MUST guard **`1 <= amount_sats <= 100_000_000`** (failing closed with `ErrorCode::WalletInvoiceMalformed` outside bounds).
>    - Compute **`hrp = format!("lnbc{}0n", amount_sats)`** via **`amount_sats.checked_mul(10)`** (producing nano-BTC `lnbc{nano_btc}n` where `10n == 1 sat`).
>    - Build deterministic 5-bit payload from `Sha256(preimage)[..16]` starting with `'p'` (**`bech32::Fe32::P`**), and encode a **REAL BIP-173 Bech32 polymod-checksummed** invoice using the **ALREADY-PRESENT `bech32 = "0.11"` crate** (`crates/adapter-wallet-spark/Cargo.toml:18`, via `bech32::encode::<bech32::Bech32>(...)` / `bech32::Fe32::P` — **0 new Cargo dependencies!**).
> 2. **Rust `validate_mainnet_bolt11` (`crates/adapter-wallet-spark/src/lib.rs:1088`) & `validate_bitcoin_payment_target` (`crates/adapter-wallet-spark/src/lib.rs:797, 851-857`):**
>    - Enforce **real BIP-173 Bech32 polymod checksum** + strict Bech32 charset (`[02-9ac-hj-np-z]`, zero `1`/`b`/`i`/`o` in data part) + uniform ASCII case + total length `<= 2048` chars.
>    - Decode any explicit BOLT11 HRP amount (rejecting malformed, zero, leading-zero, sub-satoshi, or `> 100_000_000` sat HRP values with `ErrorCode::WalletInvoiceMalformed`) and **cross-check decoded explicit HRP sats against `amount_sats`** in `validate_bitcoin_payment_target`, failing closed with **`ErrorCode::WalletPaymentTargetMismatch`** on any discrepancy!

### 3.2 Pure-Dart Anti-Spoofing Parser & Unconditional BIP-173 Polymod (`DAG-03` Compliant — `SEC-FT2-01`)

- **Canonical File:** **`apps/client_flutter/lib/application/dm_payment_request_parser.dart`** (**Tier 2**), re-exported from `apps/client_flutter/lib/application/app_runtime_facade.dart`.
- **Pure-Dart BIP-173 Bech32 Polymod (~25 LOC, Zero New Packages):**
  - Implements **`verifyBech32Checksum(String raw)`** and **`encodeBech32(String hrp, List<int> data5Bit)`** directly inside `dm_payment_request_parser.dart` using standard BIP-173 polymod generators (`0x3b6a57b2`, `0x26508e6d`, `0x1ea119fa`, `0x3d4233dd`, `0x2a1462b3`, checksum constant `1`).
  - **`encodeBech32` is used UNCONDITIONALLY by BOTH `FakeAppRuntimeFacade.createReceiveInvoice` AND `FakeAppRuntimeFacade.createMerchantPosInvoice`** so every offline fake invoice carries a real BIP-173 Bech32 polymod checksum identical in validity to live Rust FFI `SparkWalletAdapter` invoices!
  - **`verifyBech32Checksum`** is verified **unconditionally** (**ZERO test-only bypasses!**) inside `decodeMainnetBolt11Sats`!
- **Single Source of Truth:** Move canonical `decodeMainnetBolt11Sats` out of `customer_pos_display_screen.dart` into `dm_payment_request_parser.dart`, **removing the duplicate regexes (`_mainnetBolt11CapturePattern` & `_validMainnetBolt11Pattern`) in `customer_pos_display_screen.dart`** and lifting the total invoice length cap to **`<= 2048` total chars** (supporting full real-world BOLT11 invoices with route hints). Both `private_dms_sheet.dart` and `customer_pos_display_screen.dart` consume it strictly via `app_runtime_facade.dart`—preserving **`DAG-03`** (`0` Tier-3 imports of `lib/core/security/` or `dart:ffi`).

### 3.3 Receiver-Side Strict Parsing & Anti-Spoofing Rules (`ParsedDmPaymentRequest` — `SEC-FT2-01`)

1. **Multi-Invoice Fail-Closed & URI Extraction:**
   - Scan the entire DM body for **ALL** `lightning:` URI tokens and standalone `lnbc`/`lntb`/`lnbcrt`/`lntbs` invoice tokens (preceded by start-of-string or whitespace, case-insensitive).
   - **Strict Multi-Invoice Rejection (Fail-Closed):** If **`> 1`** `lightning:` / `lnbc` (or non-mainnet Lightning) invoice tokens appear anywhere in the same DM, **reject fail-closed immediately (`return null` -> render message strictly as plain text, NO `Pay Now` card!)**.
   - When exactly `1` valid token is present:
     - Strip optional `lightning:` scheme (case-insensitive) to obtain `rawInvoice`.
     - Enforce **uniform ASCII case** (all lowercase OR all uppercase per BIP-173; reject mixed-case `LnBc...`) and **`rawInvoice.length <= 2048`**.
     - Lowercase to `normalizedInvoice` and call `decodeMainnetBolt11Sats(normalizedInvoice)`.
   - **Fail-Closed Rejections (return `null` -> render message strictly as plain text, NO `Pay Now` card):**
     - Multiple (`> 1`) `lightning:` / `lnbc` invoice tokens in the same DM.
     - Non-mainnet prefixes: `lntb` (testnet), `lnbcrt` (regtest), `lntbs` (signet).
     - Amountless invoices (`lnbc1...` with no digits before `1`).
     - Zero amount, leading-zero digits (`lnbc0500n1...`), sub-satoshi fractions (`n % 10 != 0`, `p % 10000 != 0`), or `> 100_000_000` sats (`1 BTC`).
     - Non-Bech32 data characters (anything outside `[02-9ac-hj-np-z]`), `< 6` data chars, or **failed BIP-173 Bech32 polymod checksum (`!verifyBech32Checksum(normalizedInvoice)`)** — unconditionally enforced with **zero test-only bypasses**.
2. **Cryptographic HRP Amount Truth, Note Extraction & Spoof Detection:**
   - **ALWAYS** display `verifiedAmountSats = decodeMainnetBolt11Sats(normalizedInvoice)` (plus receiver-local fiat estimate using receiver's own rate—suppressed when `> 24h` stale). **NEVER** display or pass any free-text number as the payment amount!
   - **Safe Optional Note Extraction:** Parser cleanly extracts the optional sender note from **either** a `Note: <text>` line (canonical 3-line format) **or** a `— <text>` suffix on the `Payment request:` header line (external-client compatibility), sanitized and displayed strictly as secondary text while NEVER overriding `verifiedAmountSats`.
   - **Text-vs-Invoice Spoof Check (`hasAmountMismatchWarning`):**
     - Strip the extracted `lightning:...` token from the DM body to inspect the surrounding free text.
     - Match all free-text satoshi claims (`(?i)\b([0-9][0-9,_]*)\s*(?:sats?|satoshis?)\b`) and BTC claims (`(?i)\b([0-9]+(?:\.[0-9]+)?)\s*btc\b`), plus check for Unicode BiDi override/isolate chars (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E`, `U+200F`, `U+061C`).
     - If **any** free-text claimed satoshi/BTC value disagrees with `verifiedAmountSats`, OR if any BiDi override character is present, set `hasAmountMismatchWarning = true`!
   - **Card Display Invariant & Required Widget Keys:**
     - Shows `"Verified from invoice"` (`Key('dm_payment_request_verified_sats_<id>')`) + bold LTR `<verifiedAmountSats> sats` (and receiver-computed local fiat if fresh).
     - Whenever **`hasAmountMismatchWarning == true`**, MUST render the explicit warning banner with **`Key('dm_payment_request_mismatch_warning_<id>')`**: `"Message text disagrees with the invoice amount. Only the invoice-verified amount below will be paid."`
     - Incoming peer messages show a **`Pay Now`** CTA (`Key('dm_pay_request_btn_<id>')`); outgoing own messages render a read-only `"Payment Request Sent"` summary card (no self-pay button).
3. **Payment Execution Routing (`Pay Now` -> `BitcoinAmountSheet` -> Rust Amount Cross-Check):**
   - Tapping `Pay Now` opens `showBitcoinAmountSheet` with:
     - `mode: BitcoinAmountSheetMode.send`
     - `recipientTarget: parsed.normalizedInvoice` (read-only / locked)
     - `initialAmountSats: parsed.verifiedAmountSats` (`lockAmountToInvoice: true` so the keypad cannot diverge from the cryptographically verified BOLT11 amount!)
     - `recipientDisplayName: peerDisplayName`
     - `itemTitle: parsed.sanitizedNote`
   - Submitting calls `facade.executeSendPayment(parsed.normalizedInvoice, parsed.verifiedAmountSats, memo: ...)` -> Rust `ExecuteSendPayment` -> `validate_bitcoin_payment_target`, unconditionally enforcing **BIP-173 Bech32 polymod checksum**, **Rust explicit HRP `amount_sats` cross-check (`WalletPaymentTargetMismatch`)**, **Decision A2** (`WALLET_BACKUP_REQUIRED`), **Spend PIN** (`PIN_LOCKED_COOLDOWN`), **Web guard** (`KEYSTORE_UNAVAILABLE`), **120s duplicate guard** (`WALLET_DUPLICATE_PAYMENT_GUARD`), and **balance check** (`WALLET_INSUFFICIENT_BALANCE`).

---

## 4. Zero-Dependency Pure-Dart ISO/IEC 18004 QR Matrix Encoder Compliance

### 4.1 ADR & Governance Compliance (`ADR-0002`, `ADR-0003`, `DAG-03`)

- **Zero New Dependencies:** Implementing a self-contained ISO/IEC 18004 QR Code matrix encoder + Flutter `CustomPainter` uses **only** Dart SDK `dart:convert` / `dart:typed_data` and `material_ui`—keeping `apps/client_flutter/pubspec.yaml` and `pubspec.lock` **100% untouched** (zero Tier-1 manifest edits, zero third-party supply-chain exposure, 100% compatible with hermetic `flutter test --no-pub` and `--network=none` reproducible FOSS APK builds).
- **Tier-3 Leaf Isolation (`DAG-03`):** Both `apps/client_flutter/lib/presentation/widgets/qr_code_encoder.dart` (pure matrix math) and `apps/client_flutter/lib/presentation/widgets/qr_code_view.dart` (`CustomPainter` widget) live strictly in **Tier 3** (`lib/presentation/**`) with zero `dart:ffi`, zero `lib/core/security/`, and zero network/storage access.

### 4.2 ISO/IEC 18004 Technical Profile (ECC Level M, Versions 1–17)

| Parameter | Specification | Rationale |
|---|---|---|
| **Standard** | ISO/IEC 18004:2015 Model 2 QR Code | Universally scannable by every Android/iOS camera and Lightning wallet (Zeus, Phoenix, Breez, Blink, Muun, Wallet of Satoshi). |
| **Error Correction** | **Level M (~15% codeword recovery)** via GF(256) Reed-Solomon (primitive polynomial `0x11D`) | Optimal balance between glare/crack tolerance on `$60` budget phone screens and low module density. |
| **Encoding Modes** | **Auto-select Alphanumeric vs. Byte mode:**<br>• **Alphanumeric** (`0-9 A-Z $ % * + - . / :` + space, 11 bits / 2 chars) for uppercase-safe URIs (`LIGHTNING:LNBC...`, `BITCOIN:BC1Q...`).<br>• **Byte (UTF-8)** (8 bits / byte) for mixed-case/special-char strings (`lightning:grace@kimbo.bitcoinbabies.org` where `@` requires Byte mode). | Uppercase Alphanumeric mode reduces live 350-char BOLT11 invoices from **Version 14 (`73×73`)** down to **Version 11 (`61×61`)**, dramatically improving scan speed in low-light market stalls! |
| **Version Range** | **Versions 1 (`21×21`) through 17 (`85×85`)** | Exact ISO/IEC 18004 Level M capacities:<br>• **V4 (`33×33`)**: `62 B` Byte / `90` Alnum (covers Static LN Address `lightning:user@domain` & L1 `bitcoin:bc1...`)<br>• **V10 (`57×57`)**: `213 B` Byte / `311` Alnum (covers standard BOLT11)<br>• **V14 (`73×73`)**: `362 B` Byte / `528` Alnum (covers long BOLT11 with route hints)<br>• **V17 (`85×85`)**: `504 B` Byte / `735` Alnum (covers worst-case multi-hop Spark/LN BOLT11 invoices) |
| **Structural Elements** | 3 `7×7` finder patterns + `1`-module white separators, timing patterns (row 6 / col 6), alignment patterns (`V >= 2`), dark module `(4V + 9, 8)`, all 8 mask patterns scored by ISO/IEC 18004 N1–N4 penalty rules, BCH(15,5) format string (`XOR 0x5412`), Golay(18,6) version info (`V >= 7`). | 100% spec-compliant scannable matrix. |
| **Rendering (`CustomPainter`)** | Mandatory **4-module pure `#FFFFFF` quiet zone** on all 4 sides (`BitcoinBabiesTokens.qrQuietZoneBackground`), `#1E1512`/`#000000` modules drawn with `isAntiAlias = false` and snapped rect edges (zero sub-pixel hairline artifacts). | Guarantees instant camera lock on both Dark Espresso and Daylight themes. |
| **Fail-Closed Overflow** | Empty input or payload exceeding Version 17 capacity returns `null` from `QrCodeEncoder.tryEncode(...)`, rendering a clean copy-text fallback card instead of throwing in `build()`. | Zero runtime crashes on unexpected oversized strings. |

**Surfaces Upgraded from `Icons.qr_code_2` to Real `QrCodeView`:**
1. `BitcoinAmountSheet` — Receive Static Lightning Address (`lightning:<lud16>`), Created Lightning Invoice (`LIGHTNING:<BOLT11_UPPER>`), On-Chain Bitcoin L1 Address (`BITCOIN:<BC1_UPPER>`), and Shop POS Invoice (`LIGHTNING:<BOLT11_UPPER>`).
2. `CustomerPosDisplayScreen` — Active 2nd-Screen Countertop Invoice QR (`LIGHTNING:<BOLT11_UPPER>` or `<spark1...>`).

**Deterministic Verification Requirements (`flutter test --no-pub`):**
- Assert finder patterns (`7×7`), separators, timing patterns, alignment patterns (`V2..V17`), dark module `(4V + 9, 8)`, and valid BCH(15,5) format / Golay(18,6) version bitstrings.
- Assert **GF(256) Reed-Solomon syndrome `== 0`** on every interleaved RS block for: (a) `"HELLO WORLD"` (V1-M golden vector), (b) `"lightning:mamagrace@kimbo.bitcoinbabies.org"` (Byte mode), (c) `350`-char `LIGHTNING:LNBC...` invoice (Alphanumeric mode), and (d) `450`-byte UTF-8 Byte-mode payload.
- Assert fail-closed `null` on empty string and `> 735`-char overflow.

---

## 5. Bounded-Context & Blast-Radius Tier Classification (Complete File Map)

Classified verbatim against [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](BOUNDED_CONTEXTS_AND_TIER_MAP.md) §4 and `.agents/hooks/guard.mjs` (including `QA-P3-03` Default-Deny for unmapped paths):

| File Path | Bounded Context | Blast-Radius Tier | Reason / Exact Change Scope |
|---|---|---|---|
| `crates/core-protocol-engine/src/commerce.rs` | `BC-03` / `BC-04` | **Tier 1 (`HITL_REQUIRED`)** | Shared zero-I/O `validate_market_listing_30402` (exact `["-"]` count/len `== 1`, `U+061C`/`U+2060`/`U+00AD` BiDi reject, `SEC-FT2-05` `member_p2p` reserved-keyword reject) + `validate_market_listing_image_ref` (fail-closed `community_blossom_origin == None`, exact host + `/blossom/<64hex>`). |
| `crates/app-runtime/src/lib.rs` | `BC-01` / `BC-04` | **Tier 1 (`HITL_REQUIRED`)** | `RuntimeCommand::PublishMarketListing` + `RuntimeCommand::ResetToCommunityLightningAddress { slot }` (`SEC-FT2-03`: native vault, Shop provisioned, Decision A2, Shop Spend PIN, 72h anti-swap stamp), volatile `market_listings` store + zeroization on wipe/`Drop`, redacted `Debug`, `query_market_listings`. |
| `crates/app-runtime/src/ffi_cabi.rs` | `BC-01` / `BC-04` | **Tier 1 (`HITL_REQUIRED`)** | 9th production C-ABI export `pca_runtime_query_market_listings_json` + null-handle/parity unit tests (`ResetToCommunityLightningAddress` uses existing `pca_runtime_dispatch_json`). |
| `crates/adapter-wallet-spark/src/lib.rs` | `BC-03` | **Tier 1 (`HITL_REQUIRED`)** | `SEC-FT2-01`: `create_receive_invoice` (`1 <= sats <= 100_000_000`, `checked_mul(10)`, real BIP-173 Bech32 polymod via existing `bech32 = "0.11"` + `Fe32::P`) + `validate_mainnet_bolt11` polymod/charset + HRP `amount_sats` cross-check (`WalletPaymentTargetMismatch`). `SEC-FT2-03`: `prior_community_handle: Option<String>` on `BoundLightningAddressRecord` (preserved across BYO & zeroized on wipe) + `reset_to_community_lightning_address(...)`. |
| `justfile` | CI / R3.5 | **Tier 1 (`HITL_REQUIRED`)** | Update `check-prod-ffi-exports` required list from `8` to `9` symbols (+`pca_runtime_query_market_listings_json`); keep `0` test symbols. |
| `apps/client_flutter/test/**` *(new/updated tests)* | QA / R3.2 | **Tier 1 (Default-Deny unmapped)** | Flutter widget, QR matrix RS-syndrome, unconditional BIP-173 DM anti-spoofing, RAM photo cache zeroization, External LN revert, and live host-dylib FFI parity tests. *(Unmapped in `guard.mjs` -> defaults to Tier 1 per `QA-P3-03`.)* |
| `crates/app-runtime/src/queries/mod.rs` | `BC-04` | **Tier 2** | Add `MarketListingDto` read-only projection struct. |
| `services/relay-server/src/ws_transport/mod.rs` | `BC-04` | **Tier 2** | `SEC-FT2-02`: Atomic `handle_parameterized_replaceable_30402` (`AND pubkey = ?` on `SELECT`/`DELETE`, `(created_at DESC, id ASC)` winner + identical-`id` reject, preserved `channel_scope`/`expiration_unix`); fail-closed multi-filter & empty-`kinds` `parse_req_filters` (`MAX_REQ_FILTER_ITEMS` on `#h`/`#d`/`#cohort`, backfill-only `#d` matching leaving Tier-1 `live_revocation.rs` untouched); Decision A5 `verified_merchant_discount`-scoped counts + `ClockPort` volatile `merchant_promo_broadcasts_24h` spam guard. |
| `crates/adapter-relay-sync/tests/market_listings_30402_e2e.rs` | `BC-04` | **Tier 2** | Live loopback `AppRuntimeRelaySyncBridge` <-> `relay-server` persistence, replacement, stale/same-`id` reject, `#d` multi-filter ACL, promo 24h replaceability spam guard, and `NEG-01` test suite. |
| `apps/client_flutter/lib/application/dm_payment_request_parser.dart` | `BC-03` | **Tier 2** | `SEC-FT2-01`: ~25-LOC pure-Dart BIP-173 Bech32 polymod `verifyBech32Checksum` + `encodeBech32`, canonical `decodeMainnetBolt11Sats` (`<= 2048`, zero test bypasses), 3-line `formatDmPaymentRequest`, and anti-spoofing `parseDmPaymentRequest` (fail-closed on `> 1` invoices, `Note:`/`—` note extraction, `DAG-03` compliant). |
| `apps/client_flutter/lib/application/image_picker_service.dart` | `BC-05` | **Tier 2** | Add ~65-LOC zero-dependency pure-Dart FIPS 180-4 `sha256Hex(Uint8List)` for EXIF-stripped photo -> `blossom://<64hex>` derivation. |
| `apps/client_flutter/lib/application/community_models.dart` | `BC-04` | **Tier 2** | Extend `MarketProductItem` (description, listingId, currency, imageRef/Bytes) + add `MarketListingPublishResult`. |
| `apps/client_flutter/lib/application/app_runtime_facade.dart` | `BC-04` / `BC-03` | **Tier 2** | Re-export `dm_payment_request_parser.dart`, unconditional `encodeBech32` in `FakeAppRuntimeFacade.createReceiveInvoice` & `createMerchantPosInvoice`, add `publishMarketListing(...)`, `resetToCommunityLightningAddress({required bool isShop})` + Rust-parity `lud16` validator (`SEC-FT2-03`), and owned-copy bounded zeroized RAM photo cache (`<= 32` entries AND `<= 16 MiB`) with `cachedListingPhotoCount` (`SEC-FT2-04`). |
| `apps/client_flutter/lib/application/rust_ffi_runtime_facade.dart` | `BC-04` | **Tier 2** | Bind `pca_runtime_query_market_listings_json` + `publish_market_listing` + `reset_to_community_lightning_address` commands + owned-copy RAM photo cache zeroization on wipe/`dispose()`. |
| `apps/client_flutter/lib/presentation/widgets/qr_code_encoder.dart` | `BC-03` (UI) | **Tier 3** | Zero-dependency pure-Dart ISO/IEC 18004 QR Code encoder (V1–V17, ECC M, Alnum+Byte, GF(256) RS). |
| `apps/client_flutter/lib/presentation/widgets/qr_code_view.dart` | `BC-03` (UI) | **Tier 3** | Crisp `CustomPainter` QR widget with 4-module `#FFFFFF` quiet zone & fail-closed fallback. |
| `apps/client_flutter/lib/presentation/screens/compose_sheets.dart` | `BC-04` (UI) | **Tier 3** | Upgrade `MarketAddProductSheet` to `kind: 30402` publisher (owned-copy EXIF-stripped photo zeroized on remove/dispose, description, allowlisted categories, optional discount, `trace_id:` errors). |
| `apps/client_flutter/lib/presentation/tabs/market_tab.dart` | `BC-04` (UI) | **Tier 3** | Render `kind: 30402` listing photo preview, description, verified/member cues; reserve Sun-Gold `#F9C53D` strictly for Verified Merchant badges / `verified_merchant_discount` (`SEC-FT2-05`). |
| `apps/client_flutter/lib/presentation/screens/private_dms_sheet.dart` | `BC-03` (UI) | **Tier 3** | Anti-spoofed DM Payment Request card (`Pay Now` -> `BitcoinAmountSheet` + `Key('dm_payment_request_mismatch_warning_<id>')` banner) + optional shortcut opening `BitcoinAmountSheet(mode: receive)`. |
| `apps/client_flutter/lib/presentation/screens/bitcoin_amount_sheet.dart` | `BC-03` (UI) | **Tier 3** | Replace placeholder `Icons.qr_code_2` with real `QrCodeView` (Static LN Address, Invoice, L1, POS), primary `Send Request via DM` -> `dm_payment_request_picker` flow, keyboard-safe `+ Note` dialog, and `lockAmountToInvoice` mode. |
| `apps/client_flutter/lib/presentation/screens/customer_pos_display_screen.dart` | `BC-03` (UI) | **Tier 3** | Replace placeholder `Icons.qr_code_2` with real `QrCodeView`; delete duplicate BOLT11 regexes and consume canonical `decodeMainnetBolt11Sats` from `app_runtime_facade.dart`. |
| `apps/client_flutter/lib/presentation/tabs/settings_tab.dart` | `BC-03` (UI) | **Tier 3** | Relocated collapsed `Advanced Wallet Settings` external Lightning Address form wiring toggle-off / `Switch Back to App Wallet` to `facade.resetToCommunityLightningAddress(isShop: ...)` (`SEC-FT2-03`). |
| `apps/client_flutter/lib/presentation/app_shell.dart` | `BC-04` (UI) | **Tier 3** | Wire `MarketAddProductSheet` -> `publishMarketListing`, DM `Pay Now` -> `showBitcoinAmountSheet`, Townsquare 2-way header/DM FAB, and Wallet header polish. |

**Explicitly Untouched Tier-1 Paths (Zero Drift Guarantee):**
- `**/pubspec.yaml`, `**/pubspec.lock`, `**/Cargo.toml`, `Cargo.lock`, `deny.toml` — **0 new dependencies** (reuses existing `bech32 = "0.11"` in `crates/adapter-wallet-spark/Cargo.toml`)
- `migrations/**` — **0 SQL migrations**
- `crates/core-types/**`, `crates/core-custody/**`, `crates/core-redaction/**` — **untouched**
- `services/relay-server/src/{startup_preflight,tombstone_ledger,sovereign_export,live_revocation}.rs` — **untouched** (`live_revocation.rs` remains 100% fail-closed on live subscription ACLs & revocation)
- `.agents/**`, `AGENTS.md`, `GEMINI.md` — **untouched**

### 5.1 Human Operator Tier-1 Authorization Summary

Because `PublishMarketListing`, `ResetToCommunityLightningAddress`, `pca_runtime_query_market_listings_json`, `validate_market_listing_30402`, the `SparkWalletAdapter` BIP-173 Bech32 polymod + HRP cross-check + `prior_community_handle` revert contract, and `justfile` 9-symbol export check fit strictly inside the **exact same 5 explicit Tier-1 files** (`0` new Tier-1 files, plus Tier-1 default-deny `apps/client_flutter/test/**`), Human Operator authorization is explicitly surfaced prior to Phase 4 Finetune Round 2 implementation, followed by independent verification (`author != verifier`) across `security-auditor`, `qa-strategist`, and `code-reviewer` plus full `just verify-r3-gate` (3x zero-flake).
