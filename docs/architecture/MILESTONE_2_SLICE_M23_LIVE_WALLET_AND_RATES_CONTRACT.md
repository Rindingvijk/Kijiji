---
artifact_id: ARCH-M2S3-001
title: "Milestone 2 · Slice M2.3 Architecture Contract — Live Spark Regtest Wallet, Primary Breez Fiat Rates, Single Swappable Platform Domain, Modular Home Tiles & Redesigned Wallet/Receipt UX"
phase: "Phase 5 (Deployment & Operations Readiness — Milestone 2 · Slice M2.3)"
status: "Proposed for Multi-Role Gate Review (Human Operator Decisions Locked 2026-12-20)"
author_role: architect
reviewers:
  - security-auditor
  - qa-strategist
  - code-reviewer
  - deploy-ops
  - design
governing_adrs:
  - docs/adr/ADR-0002-client-platform-and-shared-core.md
  - docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md
  - docs/adr/ADR-0004-community-relay-and-blossom-stack.md
  - docs/adr/ADR-0005-supporting-services-push-scanning-and-cicd.md
  - docs/adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md
parent_specs:
  - docs/architecture/LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md
  - docs/architecture/PHASE_5_SLICE_53_LIVE_TLS_AND_SPARK_CONTRACT.md
  - docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md
  - docs/AUTOMATED_BUGFIX_PREREQUISITES.md
human_decisions_locked: "Human Operator Ramon Korpel `/grill-me` Slice M2.3 + Home/Wallet lock (2026-12-20)"
last_updated: "2026-12-20"
---

# Milestone 2 · Slice M2.3 Architecture Contract: Live Spark Regtest Wallet, Primary Fiat Rates, Modular Home Tiles & Wallet/Receipt Redesign

## 0. Scope & Non-Negotiable Architectural Invariants

This contract specifies the bounded architecture for **Milestone 2 · Slice M2.3** across shared Rust core (`crates/core-types`, `crates/core-ports`, `crates/core-protocol-engine`, `crates/adapter-wallet-spark`, `crates/app-runtime`), Community Relay (`services/relay-server`), and the neutral Kijiji Flutter client (`apps/client_flutter`), implementing the five product and engineering decisions locked by Human Operator **Ramon Korpel** on `2026-12-20`:

1. **Live `breez-sdk-spark` `0.29.0` Regtest in `app-runtime` + Single Swappable Platform Domain** (`DEFAULT_PLATFORM_LNURL_DOMAIN`, Personal & Shop independent Spark vaults, `ADR-0006` §8 default-address alignment, `SEC-P4S5-02` dual-domain signer pinning, Path 1 client-relayed `kind: 9735` Zap Receipts).
2. **Primary Live Fiat Rates from Breez Spark (`sdk.list_fiat_rates()` / `sdk.list_fiat_currencies()`)** with full `INT-04` freshness/suppression guards (`<= 3600s` fresh, `<= 86400s` amber, `> 86400s` hard sats-only), real local rate-history ring buffer (zero fake `+2.4%` or synthetic sparkline points), and per-user currency override.
3. **Modular Dynamic `Home` Tab (`HomeTile` Architecture)** with strictly zero hardcoded mock data in live communities and **strictly zero DM plaintext** on `Home` (`FLAG_SECURE = false`).
4. **Wallet Tab Redesign + Personal/Shop Switcher + Paper-Style Digital Receipt & Zero-GPS `ReceiptPrinterPort` Seam** (tap-to-hide balance privacy toggle, unmistakable Espresso Personal vs. Sun-Gold Shop surface + mandatory Shop confirmation/PIN gate, decluttered activity/toasts, Lightning Address quick Copy+QR, serrated paper receipt sheet + OS-paired Classic BT SPP/RFCOMM ESC/POS seam).
5. **Unified Smart Send + Clean Receive + Configurable Quick-Zap Default (`Settings -> Wallet`)**.

### Binding System Invariants

| Invariant ID | Non-Negotiable Requirement | Enforcement Mechanism |
|---|---|---|
| **`INV-M23-01` (Offline R3 Parity)** | `crates/app-runtime` and `crates/adapter-wallet-spark` MUST retain `default = []`. Under default features, **`0` `breez-sdk-spark` crates** compile and `just verify-r3-gate` + `SQLX_OFFLINE=true cargo test --workspace --offline` remain 100% offline-hermetic (`3/3` zero-flake). | `cargo tree --offline -e features -p app-runtime` negative assertion + `just verify-r3-gate`. |
| **`INV-M23-02` (Exact 17 C-ABI Exports)** | **`0` new C-ABI exports** in `crates/app-runtime/src/ffi_cabi.rs`. All new commands and read queries route strictly through existing `pca_runtime_dispatch_json` (mirroring `RuntimeCommand::QuerySyncStatus`) and additive DTO fields on `pca_runtime_query_wallet_snapshot_json` / `pca_runtime_query_profile_state_json`. | `scripts/check_prod_ffi_exports.mjs` (`17 prod / 0 test`). |
| **`INV-M23-03` (Regtest Lock & `CR-P3-07`)** | `app-runtime/live-spark-sdk` hard-locks `LiveSparkNetwork::Regtest`. `live-spark-mainnet` remains strictly **OFF** and unforwarded until `GC5-10` Human Production Go-Live. Zero `config.apiKey` committed to Git; Regtest works both with and without runtime `PCA_BREEZ_API_KEY`. | `crates/adapter-wallet-spark/src/live_spark.rs` (`LiveSparkNetwork`), `scripts/check_spark_bitcoin_only.mjs`, `gitleaks`. |
| **`INV-M23-04` (Zero DM Plaintext on Home)** | `Home` runs with `FLAG_SECURE = false` (`app_shell.dart:80-86`). The conditional Unread DMs Home tile MUST transmit and render **count + sender avatar/display name ONLY** — zero message body, snippet, or preview field in Rust DTOs or Dart models. | Typed `UnreadDmSenderSummaryDto` (`#[serde(deny_unknown_fields)]`) + widget & Rust unit tests. |
| **`INV-M23-05` (Zero-GPS & Zero-Location Printing)** | `ReceiptPrinterPort` targets strictly OS-paired Classic BT SPP/RFCOMM (`0` `BLUETOOTH_SCAN`, `0` `ACCESS_FINE_LOCATION`, `0` `ACCESS_COARSE_LOCATION`). Tier-1 ESC/POS formatter rejects `0x1B`/`0x1D` injection and enforces `ErrorCode::ReceiptPiiViolation`. | `AndroidManifest.xml` check, `crates/core-protocol-engine/src/receipt.rs` unit tests, `NEG-19` / `NEG-23`. |
| **`INV-M23-06` (`NEG-19` Neutral Kijiji & Single Domain Constant)** | Zero hardcoded pilot strings and zero scattered platform domain literals in Rust, Relay, or Flutter. `DEFAULT_PLATFORM_LNURL_DOMAIN` in `crates/core-types/src/constants.rs` is the sole canonical definition (interim `"rindingvijk.com"` -> 1-line swap to `<PENDING_FINAL_KIJIJI_DOMAIN>`). | Runtime snapshot propagation (`platform_lnurl_domain`) + static grep lint. |
| **`INV-M23-07` (`SEC-P4S5-02` Dual-Domain Signer Pinning)** | `services/relay-server` pins `platform_lnurl_nostr_pubkey` alongside community `authoritative_lnurl_nostr_pubkey` in the 7-point `kind: 9735` verifier; client-supplied signer pubkeys remain unconditionally forbidden. | `startup_preflight.rs` + `ws_transport/mod.rs::handle_zap_receipt_9735`. |

---

## 1. Live `breez-sdk-spark` Regtest in `app-runtime` & Single Swappable Platform Domain

### 1.1 Opt-In Feature Forwarding (`crates/app-runtime/Cargo.toml`)
Add a single opt-in feature in `crates/app-runtime/Cargo.toml` while preserving `default = []` and `live-network` untouched:

```toml
[features]
default = []
live-network = [
    "adapter-relay-sync/live-relay-tls",
    "adapter-wallet-spark/live-tls",
]
# Opt-in Milestone 2.3 live Bitcoin-only Spark Regtest wallet + native Breez fiat rates.
# Default builds (`default = []`) compile 0 Spark SDK crates (`INV-M23-01`).
# `live-spark-mainnet` is intentionally NOT forwarded until GC5-10 Production Go-Live.
live-spark-sdk = [
    "live-network",
    "adapter-wallet-spark/live-spark-sdk",
]
test-ffi-harness = [
    "core-custody/test-fast-kdf",
    "adapter-wallet-spark/test-fault-injection",
]
```

### 1.2 Independent Personal & Shop Spark Vault Wiring (`AppRuntime`)
Per `ADR-0003`, `LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §0 #4, and `live_spark.rs:102-152,1225-1310`:
- `AppRuntime` retains deterministic offline `wallet: SparkWalletAdapter` (`ProfileSlot::Personal`) and `shop_wallet: SparkWalletAdapter` (`ProfileSlot::Shop`) unconditionally for `default = []`, Web (`is_web_surface == true`, zero Web seed custody per `DAG-04`), and offline degradation.
- Under `#[cfg(feature = "live-spark-sdk")]`, `AppRuntime` adds two strictly isolated optional slots:
  - `live_personal_spark: RwLock<Option<Arc<LiveSparkWalletAdapter>>>`
  - `live_shop_spark: RwLock<Option<Arc<LiveSparkWalletAdapter>>>`
- **App-Private Directory Isolation:** When native storage is configured (`ConfigureNativeStorage`) and a slot's separated BIP-39 vault is loaded (`NS_VAULT_PERSONAL` or `NS_VAULT_SHOP`, enforcing `shop_pubkey != personal_pubkey`), `AppRuntime` initializes `LiveSparkWalletAdapter::connect(...)` lazily or on slot activation using:
  - `LiveSparkConfig::from_env(LiveSparkNetwork::Regtest, storage_root_dir.join("spark").join("personal"))` for `ProfileSlot::Personal`
  - `LiveSparkConfig::from_env(LiveSparkNetwork::Regtest, storage_root_dir.join("spark").join("shop"))` for `ProfileSlot::Shop`
- **Graceful Degradation (`CR-P3-07`):**
  - On `LiveSparkNetwork::Regtest`, `PCA_BREEZ_API_KEY` may be set (`Some(Zeroizing<String>)`) OR unset (`None`) — `LiveSparkConfig::validate` permits both (`live_spark.rs:249-263`).
  - If `LiveSparkWalletAdapter::connect(...)` fails because the device is offline or Lightspark Regtest operators are temporarily unreachable, `AppRuntime` records `live_spark_connected = false`, surfaces a non-fatal degraded status in `WalletSnapshotDto`, keeps local cached balance/activities readable, and allows explicit retry without crashing or corrupting vault custody.
- **Session Wipe Hygiene:** `LockAndWipeSession` and `AppRuntime::drop` invoke `wipe_session_state()` + `disconnect()` on both live slots and drop both `Arc<LiveSparkWalletAdapter>` handles immediately.

### 1.3 `LiveSparkWalletAdapter` Capability Extensions (`crates/adapter-wallet-spark/src/live_spark.rs`)
Keeping `live_spark.rs` as the **sole module in the workspace** importing `breez_sdk_spark` (`SEC-P3-05`), extend `LiveSparkWalletAdapter` (all behind `#[cfg(feature = "live-spark-sdk")]`, wrapped in `run_on_owned_runtime` with `LIVE_SDK_CALL_TIMEOUT_SECS = 30` and `sanitize_sdk_error`) with:
1. **`fetch_fiat_rates(&self, trace_id: &str) -> Result<Vec<FiatRateQuote>, DomainError>`**: Calls `sdk.list_fiat_currencies()` and `sdk.list_fiat_rates()` (native in pinned `breez-sdk-spark 0.29.0`, `crates/breez-sdk/core/src/sdk/api.rs:126-147`) and converts each positive finite rate into integer `sats_per_major_unit_x100: u64` (§2.1).
2. **`sync_balance_and_payments(&self, trace_id: &str) -> Result<LiveSparkBalanceSnapshot, DomainError>`**: Calls `sdk.get_info(GetInfoRequest { ensure_synced: Some(false) })` and `sdk.list_payments(...)`, filtering every payment through `reject_non_bitcoin_payment` (`live_spark.rs:993-1047`) so zero token/conversion entries ever cross the `WalletPaymentPort` boundary.
3. **`create_onchain_receive_address(&self, now_unix: i64, trace_id: &str) -> Result<String, DomainError>`**: Enforces Decision A2 (`require_wallet_backup_active`) and calls `sdk.receive_payment(ReceivePaymentRequest { payment_method: ReceivePaymentMethod::BitcoinAddress })`, validating `bcrt1...` prefix on Regtest (`bc1...` on future Mainnet).
4. **`create_spark_receive_address(&self, now_unix: i64, trace_id: &str) -> Result<String, DomainError>`**: Enforces Decision A2 and calls `ReceivePaymentMethod::SparkAddress`, validating `sparkrt1...` on Regtest.
5. **`check_lightning_address_available` / `register_lightning_address` / `get_lightning_address`**: Enforces Decision A2 (`WALLET_BACKUP_REQUIRED` while `LockedUnbacked`), handle normalization (`normalize_and_validate_handle`), and public FQDN check (`is_valid_public_fqdn`). Note: `config.lnurl_domain` remains `None` by default (`SEC-P3-05`) to prevent silent `breez.tips` auto-registration; live LNURL registration is invoked only after explicit backup activation against the resolved target domain.
6. **`drain_received_zap_receipts(&self, trace_id: &str) -> Result<Vec<NostrEventEnvelope>, DomainError>`**: Reads `PaymentDetails::Lightning { lnurl_receive_metadata: Some(meta), .. }` from incoming completed payments, extracts signed `meta.nostr_zap_receipt` JSON (`kind: 9735`), parses strictly into `NostrEventEnvelope`, and marks extracted `payment_id`s in a bounded RAM dedup set so Path 1 client-relayed receipts can be published idempotently over the member's authenticated `NIP-42` WebSocket (`LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §1.4 & §2.1).

### 1.4 Single Swappable Platform Domain Config (`INV-M23-06`)
1. **Canonical Rust Constant (`crates/core-types/src/constants.rs:101-104`):**
   ```rust
   /// Canonical permanent Kijiji platform LNURL domain (`ADR-0006` §4.1 & §8 Amendment 1).
   /// Interim Staging/pilot domain `"rindingvijk.com"` — swapping to `<PENDING_FINAL_KIJIJI_DOMAIN>`
   /// requires editing ONLY this single line across the entire Rust, Relay, and Flutter workspace.
   pub const DEFAULT_PLATFORM_LNURL_DOMAIN: &str = "rindingvijk.com";

   /// Backward-compatible alias pointing strictly to [`DEFAULT_PLATFORM_LNURL_DOMAIN`].
   pub const DEFAULT_FALLBACK_LNURL_DOMAIN: &str = DEFAULT_PLATFORM_LNURL_DOMAIN;
   ```
2. **Protocol Engine Default-Domain Alignment (`crates/core-protocol-engine/src/handles_and_profiles.rs:283-298`):**
   - Update `resolve_effective_lnurl_domain(_nip11: &CircularEconomyNip11V1) -> (CommunityLnurlMode, String)` so it **ALWAYS** returns `(CommunityLnurlMode::SharedFallbackDomain, DEFAULT_PLATFORM_LNURL_DOMAIN.to_string())`, matching `ADR-0006` §8.1 (Permanent Kijiji Address is ALWAYS default on backup activation).
   - Add **`pub fn resolve_optional_community_alias_domain(nip11: &CircularEconomyNip11V1) -> Option<(CommunityLnurlMode, String)>`** returning `Some((lp.mode, lp.lnurl_domain.clone()))` strictly when `lp.mode != CommunityLnurlMode::SharedFallbackDomain && is_valid_public_fqdn(&lp.lnurl_domain)` (and `lp.lnurl_domain != DEFAULT_PLATFORM_LNURL_DOMAIN`).
3. **Dual-Active Address Model & Automatic Safe Fallback (`crates/adapter-wallet-spark` + `crates/app-runtime`):**
   - `AppRuntime::reserve_lightning_handle_inner` (`crates/app-runtime/src/lib.rs:3663-3727`) ALWAYS reserves/provisions `<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>` first as the permanent default address (`CommunityLnurlMode::SharedFallbackDomain`).
   - `ProfileSlotSnapshotDto` exposes:
     - `platform_lnurl_domain: String` (canonical `DEFAULT_PLATFORM_LNURL_DOMAIN`)
     - `permanent_lud16: Option<String>` (`<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>`)
     - `community_alias_lud16: Option<String>` (`<handle>@<community-domain>` when claimed)
     - `active_address_source: ActiveLightningAddressSource` (`permanent_kijiji` | `community_alias` | `custom_byo`)
     - `fallback_notice: Option<String>` (single calm notice surfaced once after Automatic Safe Fallback restores the permanent Kijiji address upon community move, revocation, or alias unavailability).
   - **Shop Switch Guard:** Switching `ProfileSlot::Shop`'s active address between `permanent_kijiji`, `community_alias`, and `custom_byo` strictly requires `guard_slot_spend_pin(ProfileSlot::Shop)` and updates `payout_target_changed_at_unix = now` (triggering the 72h customer safety notice, `SEC-P4S5-05`).
4. **Zero Scattered Literals in Flutter:**
   - Remove hardcoded `'rindingvijk.com'`, `'kijiji.app'`, and `'joinkijiji.com'` domain checks from `apps/client_flutter/lib/application/app_runtime_facade.dart:182-197`.
   - `AppRuntimeFacade` exposes `String get platformLnurlDomain;` hydrated directly from Rust `ProfileStateSnapshotDto.platform_lnurl_domain` / `WalletSnapshotDto.platform_lnurl_domain` (with `FakeAppRuntimeFacade` defaulting to `'rindingvijk.com'` strictly for offline widget tests). `isPermanentPlatformLnurlAddress(String? lud16, {required String platformDomain})` compares exclusively against the runtime-provided domain.

### 1.5 Relay Dual-Domain `kind: 9735` Signer Pinning (`SEC-P4S5-02`)
Update `services/relay-server/src/startup_preflight.rs` and `services/relay-server/src/ws_transport/mod.rs:4565-4600`:
- **`RelayServerConfig` (`startup_preflight.rs:34-47`):** Add `pub platform_lnurl_nostr_pubkey: Option<String>`.
- **Fail-Closed Boot Parsing (`parse_lnurl_env_config` + `run_startup_preflight`):**
  - Read optional `PCA_PLATFORM_LNURL_NOSTR_PUBKEY`. When set, MUST be canonical 64-char lowercase hex and MUST NOT equal `owner_pubkey_hex64` (fails closed with `RelayFailClosedMisconfigured`, zero raw echo).
  - When `lnurl_profile.mode == SharedFallbackDomain` and `PCA_PLATFORM_LNURL_NOSTR_PUBKEY` is unset, `platform_lnurl_nostr_pubkey` inherits `Some(lp.authoritative_lnurl_nostr_pubkey.clone())`.
- **7-Point `kind: 9735` Verifier (`handle_zap_receipt_9735`, `ws_transport/mod.rs:4579-4600`):**
  - Resolve the recipient's active handle row (if any) from `community_handles` for `recipient_pk` (`status = 'active'`).
  - Determine `(pinned_signer, is_external_lnurl)` strictly from server config (NEVER from client tags or payloads):
    1. **Community Alias Active (`mode != SharedFallbackDomain` and handle's `lnurl_domain == lp.lnurl_domain`):**
       - Require `lp.authoritative_lnurl_nostr_pubkey` (and `is_external_lnurl = lp.mode != CommunityLnurlMode::SelfHostedCommunityLnurl`).
    2. **Permanent Kijiji Platform Address (default, or handle's `lnurl_domain == DEFAULT_PLATFORM_LNURL_DOMAIN`):**
       - Require `state.config.platform_lnurl_nostr_pubkey` (and `is_external_lnurl = true`).
    3. **Dual-Active Reception Window:** Because both the Permanent Kijiji Address and an optional Community Alias remain live simultaneously on the recipient's Spark wallet (`ADR-0006` §8.1 #2), if a recipient has BOTH a Mode A/B Community Alias and a Permanent Kijiji Address, accept a `kind: 9735` whose `ev.pubkey` matches EITHER the server-pinned `platform_lnurl_nostr_pubkey` (enforcing `is_external_lnurl = true` -> restricted-channel comments MUST be empty!) OR the server-pinned community `authoritative_lnurl_nostr_pubkey` (enforcing `is_external_lnurl = lp.mode != SelfHostedCommunityLnurl`). Never accept any human member pubkey or unpinned third-party key!
  - All other 6 verification points (BIP-340 sigs on `9735` + `9734`, `NIP-70` `["-"]` + exact 2-element `["relays", canonical_wss]`, BOLT11 `description_hash == SHA256(9734)`, positive amount binding, positive zappable-kind allowlist + tri-party inherited `channel_scope` ACL, and single-tx `payment_hash` dedup) remain 100% preserved with uniform failure `OK [id, false, "blocked: WALLET_ZAP_RECEIPT_INVALID"]`.

---

## 2. Primary Live Fiat Rates from Breez Spark (`INT-04`)

### 2.1 Conversion & Freshness Contract
- **Primary Source:** `breez-sdk-spark 0.29.0` `sdk.list_fiat_rates()` + `sdk.list_fiat_currencies()` inside `LiveSparkWalletAdapter` — ensuring fiat prices shown on Home, Wallet, Send, Receive, Market, and POS match Spark's own payment conversions with zero rate discrepancy and zero extra HTTP dependencies.
- **Deterministic Fixed-Point Normalization (`crates/core-protocol-engine/src/commerce.rs`):**
  - Pure function **`fiat_major_per_btc_to_sats_per_major_x100(fiat_per_btc: f64, trace_id: &str) -> Result<u64, DomainError>`**:
    - Rejects `!fiat_per_btc.is_finite() || fiat_per_btc <= 0.0` fail-closed (`ErrorCode::ExchangeRateUnavailable`).
    - Computes `raw = ((100_000_000.0_f64 * 100.0_f64) / fiat_per_btc).round()`.
    - Rejects values `< 1.0` or `> (u64::MAX as f64)` fail-closed (`ErrorCode::ExchangeRateUnavailable`).
    - Returns integer `sats_per_major_unit_x100: u64` (e.g., if `1 BTC = 10_000_000 KES`, `1 KES = 10.00 sats` -> `1_000`).
- **Full `INT-04` Freshness & Hard 24h Suppression:**
  - Evaluated strictly against Rust `ClockPort` (`classify_rate_freshness(rate_fetched_at_unix, now_unix)`):
    - `0 <= age <= 3_600s` (`EXCHANGE_RATE_STALE_SECONDS`) -> `RateFreshnessBand::Fresh`
    - `3_600s < age <= 86_400s` (`EXCHANGE_RATE_SUPPRESS_SECONDS`) -> `RateFreshnessBand::StaleAmberWarn` (amber `"Rate > 60m old"` pill)
    - `age > 86_400s` or `age < 0` or `sats_per_fiat_major_x100 == 0` -> `RateFreshnessBand::SuppressedSatsOnly24h` (`EXCHANGE_RATE_SUPPRESSED_24H`, hard sats-only suppression: `fiat_minor_for_balance = None`, `fiatMajorFor1000Sats = None`).
- **Offline/Cache Fallback:** Persists latest verified `ExchangeRateSnapshot` map per currency under encrypted `NS_APP_STATE` (`fiat_rates_cache_v1`). When offline or when Spark is unreachable, the runtime serves the cached rate subject to exact `ClockPort` age checks (automatically transitioning to `StaleAmberWarn` after `1h` and `SuppressedSatsOnly24h` after `24h`).

### 2.2 Local Rate-History Ring Buffer (Zero Fake `+2.4%`!)
- **Persisted Key:** `NS_APP_STATE` / `"rate_history_v1"` storing `BTreeMap<String, Vec<RateHistoryPointDto>>` where each `RateHistoryPointDto` is `{ timestamp_unix: i64, sats_per_fiat_major_x100: u64 }`.
- **Bounds & Anti-Spam:** Max **`24` points per currency** (FIFO eviction), appending a new point only when `last.timestamp_unix + 300 <= now_unix` (5-minute minimum cadence) or when the currency has 0 points.
- **Real Delta Calculation (`rate_delta_bps: Option<i32>`):**
  - Strictly `None` whenever `history.len() < 2` OR `rate_freshness == SuppressedSatsOnly24h` OR `preferred_currency == "SATS_ONLY"`.
  - When `history.len() >= 2`: compute fiat-per-BTC change in integer basis points from `first.sats_per_fiat_major_x100` to `last.sats_per_fiat_major_x100`: `((first - last) * 10_000) / last` (since fewer sats per fiat major means BTC rose in fiat!).
  - **UI Contract:** When `history.len() < 2`, Home Rate card renders a **clean price-only view** (zero synthetic sparkline curve, zero fake `+2.4%` pill).

### 2.3 Per-User Currency Preference & Community Default
- **Default:** Active community's `NIP-11` `directory_card.local_currency` (e.g., `"KES"`).
- **Allowlisted Overrides (`ALLOWED_FIAT_PREFERENCES` in `core-types::constants`):** `["KES", "EUR", "USD", "TZS", "UGX", "BIF", "PKR", "SATS_ONLY"]`.
- **Storage:** Persisted in `NS_APP_STATE` / `"wallet_prefs_v1"` (`PersistedWalletPrefs { preferred_currency: Option<String>, quick_zap_default_sats: u64, active_wallet_slot: ProfileSlot }`).
- **Behavior:** `preferred_currency: None` follows the active community's `NIP-11` currency dynamically when switching communities; `"SATS_ONLY"` hides all fiat figures cleanly (`fiat_display_suppressed_by_user = true`) without showing a stale-rate error banner.

---

## 3. Modular Dynamic `Home` Tab (`HomeTile` Architecture, Zero Mockup Data)

### 3.1 Strict Removal of Hardcoded Mockup Data
In live communities (`isLiveCommunityMode == true`), the following legacy mockup literals in `apps/client_flutter/lib/presentation/tabs/home_tab.dart` MUST be completely eliminated:
- Fake `+2.4%` positive pill (`home_tab.dart:260`)
- Synthetic hardcoded `_normalizedPoints` sparkline array (`home_tab.dart:574-585`)
- Hardcoded `10..16` / `14 Sat` agenda strip dates (`home_tab.dart:352-361`)
- Hardcoded `'Weekly Sats Savings'` / `'Offline Lesson · 4 min'` classroom strings (`home_tab.dart:502,538`)

### 3.2 Ordered Modular `HomeTile` Slot Contract
`HomeTabBody` renders an ordered list of typed `HomeTile` items projected by `RuntimeCommand::QueryHomeTiles` (`HomeTilesSnapshotDto`), with deterministic visibility rules and a clean extensible registry:

| Slot # | `HomeTileKind` (`snake_case`) | Visibility Rule | Data & Privacy Invariants |
|---|---|---|---|
| **1** | `backup_required` | Shown **ONLY** while `personal_backup_state == LockedUnbacked`. | Calm Sun-Gold card prompting 3-word BIP-39 quiz; disappears immediately once `Active`. |
| **2** | `unread_dms` | Shown **ONLY** when `unread_dm_count > 0`. | **STRICT ZERO-PLAINTEXT (`INV-M23-04`):** Contains ONLY `unread_count: u32` and up to `5` `UnreadDmSenderSummaryDto` (`pubkey_hex64`, `display_name`, optional origin-pinned `avatar_url`, `latest_timestamp_unix`). **ZERO** message body, snippet, or preview field — because `Home` has `FLAG_SECURE = false`! Tapping navigates to Townsquare -> DMs (which asserts `FLAG_SECURE = true` first). |
| **3** | `bento_row` | **Always shown.** | • `shop_pos` (left): shown ONLY when `is_merchant_or_staff == true` with real `shop_name` & `shop_pubkey`.<br>• `fiat_rate` (right, or full-width for non-merchants): live Spark rate (`1k sats ≈ ...` or `SATS_ONLY` / `EXCHANGE_RATE_SUPPRESSED_24H`), real `rate_history` sparkline + `rate_delta_bps` ONLY when `history.len() >= 2`. |
| **4** | `agenda_seven_day` | **Always shown.** | 7 consecutive calendar days starting at **today** derived strictly from Rust `ClockPort` (`now_unix`, UTC day bucket `day_index = now_unix.div_euclid(86_400)` — zero `DateTime.now()` nondeterminism!). Dot marker on days with `>= 1` real `NIP-52` (`kind: 31922`/`31923`) events; tapping a day selects its events; calm empty state (*"No upcoming events this week"*) when 0 events exist. |
| **5** | `next_classroom_lesson` | Shown **ONLY** when active community has `>= 1` real uncompleted `kind: 30023` lessons. | Displays real lesson title, module/duration metadata, and completion progress. **Completely hidden** when community has `0` lessons (zero placeholder card!). |
| **6+** | `extensible_slot` *(future)* | Conditional per tile registry. | `HomeTilesSnapshotDto.tiles: Vec<HomeTileDto>` uses a tagged enum (`#[serde(tag = "tile_kind", rename_all = "snake_case")]`) so future conditional tiles (Pinned Announcements, Merchant Deals, Steward Alerts) plug cleanly into the renderer with forward-compatible unknown-tile skip in Dart. |

---

## 4. Wallet Tab Redesign, Personal/Shop Switcher & Paper Receipt + Print Seam

### 4.1 Header Privacy Toggle & Unmistakable Personal vs. Shop Switcher
1. **Tap-to-Hide Balance Privacy Toggle (`Key('wallet_balance_privacy_toggle')`):**
   - Located directly on the Wallet header balance area (`app_shell.dart` / `master_chrome.dart`).
   - Toggles masked display (`•••• sats`, fiat hidden) without altering underlying runtime state; persists as a non-secret UI toggle during the session.
2. **Personal vs. Shop Wallet Switcher (Verified Merchants with Provisioned Shop Vault):**
   - Visible strictly when `has_shop_vault == true` (verified merchant owner with provisioned independent `NS_VAULT_SHOP`).
   - Switching emits `RuntimeCommand::SetActiveWalletSlot { slot }` and refreshes `QueryWalletSlotSnapshot { slot }` from `wallet` (`Personal`) vs. `shop_wallet` (`Shop`).
   - **Unmistakable Visual Contrast (`WCAG AAA`):**
     - **Personal Wallet (`ProfileSlot::Personal`):** Espresso header (`#1E1512`, `KijijiTokens.surfaceEspresso`), white balance text, subtle `PERSONAL WALLET` pill.
     - **Shop Wallet (`ProfileSlot::Shop`):** Sun-Gold header (`#F9C53D`, `KijijiTokens.surfaceSunGold`), dark espresso ink (`#1E1512`, `> 10:1` WCAG AAA contrast — NEVER white text on yellow!), explicit **`SHOP WALLET · <ShopName>`** badge (`Key('wallet_active_shop_badge')`), and Sun-Gold accent strip.
   - **Mandatory Shop Outbound Confirmation & PIN Gate:**
     - Every outbound send when `active_slot == ProfileSlot::Shop` MUST:
       1. Display an unmistakable confirmation line in the Send review sheet: **`"Paying from Shop Wallet (<ShopName>)"`** (`Key('send_shop_wallet_confirm_banner')`).
       2. Require explicit confirmation AND enforce `guard_slot_spend_pin(ProfileSlot::Shop)` (independent Shop Spend PIN) inside Tier-1 `AppRuntime` (`ExecuteSendPayment` / `SendNip57Zap`) — Shop spends **NEVER** inherit Personal Quick-Zap PIN-less bypass!

### 4.2 Decluttered Wallet Tab Body & Lightning Address Quick Actions
- **Clean Confirmation Toast:** Remove `wallet_operation_status_card` (`wallet_tab.dart:117-170`) displaying raw `trace_id` and raw BOLT11 strings. Surface send/receive outcomes via a clean auto-dismissing confirmation toast (human message only; zero raw `trace_id` or raw invoice strings on the main tab body).
- **Minimal Activity Badges:** On settled activity rows (`PaymentStatus::Settled`), omit the noisy `"Settled"` pill (`wallet_tab.dart:455-489`). Render clear non-color icon+text badges **ONLY** for **`Pending Verification`** (amber clock) and **`Failed`** (red alert + strikethrough amount).
- **Lightning Address Card Quick Actions (`wallet_lud16_card`):**
  - Keep card body tap opening Settings -> Profiles (manage Permanent Kijiji Address / optional Community Alias / BYO).
  - Add two explicit `>= 44×44` quick icon buttons directly on the card when `lud16 != null`:
    - **Copy** (`Key('wallet_lud16_copy_btn')`) — copies active `lud16` to clipboard + shows calm `"Address copied"` toast.
    - **QR** (`Key('wallet_lud16_qr_btn')`) — opens the Clean Receive sheet directly on the active Lightning Address QR.

### 4.3 Paper-Style Digital Receipt Sheet (`WalletReceiptSheet`) & Isolated `ReceiptPrinterPort` Seam
- **Trigger:** Opens automatically when a Send/Receive payment completes (`Settled` or `PendingVerification`) AND when tapping any activity row (`Key('wallet_activity_<id>')`).
- **Visual Design (`apps/client_flutter/lib/presentation/screens/wallet_receipt_sheet.dart`):**
  - Warm paper receipt card (`#FBF9F5`) with a custom serrated zig-zag top and bottom edge (`_SerratedReceiptClipper`).
  - Displays strictly non-secret fields: Wallet label (`Personal Wallet` or `Shop · <ShopName>`), Community name, status (`Settled` / `Pending Verification` / `Failed`), tabular sats amount (`+`/`-`) + fiat equivalent (omitted cleanly when suppressed or `SATS_ONLY`), counterparty/label, formatted timestamp, and a copyable short payment reference (`receipt_ref_short` derived from truncated `idempotency_key` — **zero preimages, zero seeds, zero `nsec`, zero raw full BOLT11 secrets**!).
  - Includes a **`Print Receipt`** button (`Key('wallet_receipt_print_btn')`).
- **Tier-1 Pure ESC/POS Formatter & Zero-PII Validator (`crates/core-protocol-engine/src/receipt.rs` — `ADR-0006` §4.5 #2):**
  - `ReceiptDocument` (`crates/core-types/src/models.rs`, `#[serde(deny_unknown_fields)]`):
    `shop_or_wallet_label`, `community_name`, `receipt_ref_short`, `settled_at_utc_bucket`, `amount_sats`, `fiat_currency: Option<String>`, `fiat_major_label: Option<String>`, `payment_method_label`, `public_merchant_qr_text: Option<String>`, `thank_you_line`.
  - Pure function **`format_escpos_receipt(doc: &ReceiptDocument, trace_id: &str) -> Result<Vec<u8>, DomainError>`**:
    1. Rejects any control bytes (`0x00..=0x1F`, `0x7F`, specifically `0x1B` ESC and `0x1D` GS) in any user-supplied text field (`ErrorCode::ReceiptPiiViolation`).
    2. Runs dedicated zero-PII check rejecting `npub1`, `nsec1`, `ncryptsec1`, `lnbc`, `lntb`, `lnbcrt`, `spark1`, `sparkrt1`, 64-hex hashes/preimages, capability tokens (`pos_`, `inv_`, `pair_`, `del_`, `xfer_`, `pqr_`, `pop_`, `adm_`), BIP-39 seed phrases, and PINs (`ErrorCode::ReceiptPiiViolation`), while explicitly allowing structured `public_merchant_qr_text` (`user@domain` Lightning Address or `https://` shop verification URL).
    3. Emits deterministic 58 mm ESC/POS bytes (`ESC @` init, ASCII lines `0x20..=0x7E`, optional native `GS ( k` QR frame, feed & partial cut).
- **Isolated `ReceiptPrinterPort` (`crates/core-ports/src/domain.rs` + Tier-2 Dart Seam):**
  - Rust trait `ReceiptPrinterPort` (`print_escpos(&self, bytes: &[u8], trace_id: &str) -> Result<(), DomainError>` + `is_printer_paired(&self) -> bool`), with deterministic offline `MockReceiptPrinterAdapter` in `crates/test-doubles` supporting injectable faults (`BluetoothDisabled`, `PrinterDisconnected`, `PaperOut`, `WriteTimeout`).
  - Dart Tier-2 seam `apps/client_flutter/lib/application/receipt_printer/receipt_printer_service.dart` targeting OS-paired Classic BT SPP/RFCOMM (`ADR-0006` §4.5 #2, **strictly `0` `BLUETOOTH_SCAN`, `0` `ACCESS_FINE_LOCATION`, `0` `ACCESS_COARSE_LOCATION`**). When no printer is paired or on Web (`kIsWeb`), returns a calm non-blocking fallback status (*"No Bluetooth receipt printer paired. Pair an ESC/POS printer in Android Bluetooth settings."* / *"Receipt printing is available on Android."*). Printer failures **NEVER** fail or roll back settled payments.

---

## 5. Unified Smart Send, Clean Receive & Quick-Zap Default Setting

### 5.1 Unified Smart Send (`BitcoinAmountSheetMode.send`)
One unified `Send` entry accepting camera QR scan or clipboard paste of ANY supported target, classified deterministically by Tier-1 `core_protocol_engine::commerce::classify_smart_send_target(raw, active_network, trace_id)` (exposed via `RuntimeCommand::ClassifyPaymentTarget`):

| Target Input | Regtest (`live-spark-sdk`) | Mainnet (Offline Default / Future `GC5-10`) | Amount Behavior & Security Guards |
|---|---|---|---|
| **BOLT11 Invoice** | `lnbcrt...` (BIP-173 checksum verified) | `lnbc...` (excl. `lnbcrt...`, BIP-173 checksum verified) | Auto-extracts embedded amount and locks keypad when present; cross-network prefix hard-rejected (`WALLET_INVOICE_MALFORMED`). |
| **Lightning Address** | `user@public.fqdn` | `user@public.fqdn` | Resolves via SSRF-pinned `LnurlHttpClientPort`; editable sats/fiat keypad; 72h customer payout-pin anti-swap check (`evaluate_customer_payout_pin`). |
| **HTTPS LNURL / `lnurl1...`** | `https://...` (Bech32 `lnurl1...` decoded to `https://` only) | `https://...` | **`http://` hard-blocked fail-closed (`WALLET_PLAINTEXT_HTTP_LNURL_BLOCKED`, `NEG-03`)**; SSRF-pinned (`SEC-P4S5-03`). |
| **Spark Address** | `sparkrt1...` | `spark1...` | Editable sats/fiat keypad; cross-network prefix hard-rejected (`WALLET_INVOICE_MALFORMED`); 72h anti-swap check for merchant targets. |
| **On-Chain Bitcoin L1** | `bcrt1q...` / `bcrt1p...` | `bc1q...` / `bc1p...` / `1...` / `3...` | Enforces `>= 546 sats` (`WALLET_ONCHAIN_DUST_BELOW_MIN`), `> 20%` fee-ratio warning (`WALLET_DUST_EXIT_WARNING`), and Spend PIN always (never PIN-less!). |
| **Tokens / Non-BTC / Plaintext** | Rejected fail-closed | Rejected fail-closed | `SEC-P3-05` Bitcoin-only guard (`WALLET_INVOICE_MALFORMED` / `WALLET_ONCHAIN_ADDRESS_INVALID`). |

### 5.2 Clean Receive Sheet (`BitcoinAmountSheetMode.receive`)
- **Primary Tab (Default): `Lightning`** — Displays active Lightning Address (`<handle>@<platform-domain>` or opted-in Community Alias) with scannable QR, 1-tap copy, and `"Set Amount"` to generate a BOLT11 invoice (`CreateReceiveInvoice { slot, amount_sats }`). Strictly Decision A2 backup-gated (`WALLET_BACKUP_REQUIRED` when `LockedUnbacked`).
- **Secondary Tab: `On-Chain Bitcoin`** — Calm secondary tab generating a deposit address for the active slot (`CreateReceiveAddress { slot, rail: "bitcoin_l1" }`) displayed in readable 4-char chunks (`bcrt1q...` on Regtest, `bc1q...` on Mainnet), strictly Decision A2 backup-gated.

### 5.3 Quick-Zap Default Setting (`Settings -> Wallet`)
- Canonical constants (`crates/core-types/src/constants.rs:17-19`):
  - `DEFAULT_QUICK_ZAP_SATS: u64 = 21` *(new)*
  - `QUICK_ZAP_CAP_SATS: u64 = 1_000` *(existing — PIN-less ceiling on Personal wallet when zero 72h warnings apply)*
  - `QUICK_ZAP_MAX_CONFIG_SATS: u64 = 5_000` *(existing — hard upper ceiling)*
- `Settings -> Wallet` exposes editable Quick-Zap default presets (`21`, `50`, `100`, `500`, custom `1..=5_000 sats`) via `RuntimeCommand::ConfigureQuickZapDefault { amount_sats }`. Values `> 1_000` display a clear inline note: *"Amounts above 1,000 sats require Spend PIN."*
- Also hosts the Fiat Currency selector (`Community default (<CCY>)`, `KES`, `EUR`, `USD`, `TZS`, `UGX`, `BIF`, `PKR`, `Sats only`).

---

## 6. Exact Rust & JSON Command / Query Contract (`0` New C-ABI Exports!)

All 17 production C-ABI exports in `scripts/check_prod_ffi_exports.mjs:20-38` remain **100% frozen** (`0` added, `0` removed, `0` test exports in prod).

### 6.1 Additive Backward-Compatible Fields on Existing C-ABI Queries
1. **`pca_runtime_query_wallet_snapshot_json` (`WalletSnapshotDto`):**
   - Preserves all 10 existing fields verbatim.
   - Adds backward-compatible fields (`#[serde(default)]`):
     - `slot: ProfileSlot` (`"personal"` | `"shop"`, default `"personal"`)
     - `platform_lnurl_domain: String` (`DEFAULT_PLATFORM_LNURL_DOMAIN`)
     - `bitcoin_network: BitcoinNetwork` (`"regtest"` under `live-spark-sdk`, `"mainnet"` otherwise)
     - `live_spark_enabled: bool` & `live_spark_connected: bool`
     - `fiat_display_suppressed_by_user: bool` (`true` when `SATS_ONLY`)
     - `preferred_currency_override: Option<String>`
     - `quick_zap_default_sats: u64` (default `21`)
     - `rate_history: Vec<RateHistoryPointDto>` (`{ timestamp_unix, sats_per_fiat_major_x100 }`, `0..=24` items)
     - `rate_delta_bps: Option<i32>` (`None` when `< 2` samples or suppressed)
     - `has_shop_vault: bool` & `active_wallet_slot: ProfileSlot`
2. **`pca_runtime_query_profile_state_json` (`ProfileStateSnapshotDto` & `ProfileSlotSnapshotDto`):**
   - `ProfileStateSnapshotDto` adds `platform_lnurl_domain: String` and `optional_community_alias_domain: Option<String>`.
   - `ProfileSlotSnapshotDto` adds `permanent_lud16: Option<String>`, `community_alias_lud16: Option<String>`, `active_address_source: ActiveLightningAddressSource`, and `fallback_notice: Option<String>`.

### 6.2 New `RuntimeCommand` JSON Variants (Routed Through `pca_runtime_dispatch_json`)
Every variant preserves `#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]`, redacted `fmt::Debug`, zero caller-supplied clocks, and zeroization of sensitive inputs:

| `command` Wire Tag | JSON Request Payload | JSON `Ok.message` Response DTO | Security & Tier-1 Gates |
|---|---|---|---|
| `set_active_wallet_slot` | `{"command":"set_active_wallet_slot","slot":"personal"\|"shop"}` | `WalletSnapshotDto` JSON | Requires loaded shop vault when `slot == "shop"`. |
| `query_wallet_slot_snapshot` | `{"command":"query_wallet_slot_snapshot","slot":"personal"\|"shop"}` | `WalletSnapshotDto` JSON | Read-only; fails closed if `shop` vault unprovisioned. |
| `query_home_tiles` | `{"command":"query_home_tiles"}` | `HomeTilesSnapshotDto` JSON | Strictly zero DM plaintext (`INV-M23-04`); `ClockPort` 7-day strip. |
| `refresh_fiat_rates` | `{"command":"refresh_fiat_rates"}` | `{"currency":"KES","sats_per_fiat_major_x100":1000,"fetched_at_unix":...,"source":"spark"\|"cache","rate_history":[...]}` | Live Spark `list_fiat_rates()` under `live-spark-sdk`; cache fallback when offline. |
| `configure_fiat_preferences` | `{"command":"configure_fiat_preferences","preferred_currency":"KES"\|"EUR"\|"USD"\|"TZS"\|"UGX"\|"BIF"\|"PKR"\|"SATS_ONLY"\|null}` | `PersistedWalletPrefsDto` JSON | Strict allowlist validation (`ErrorCode::ExchangeRateUnavailable` on unknown code). |
| `configure_quick_zap_default` | `{"command":"configure_quick_zap_default","amount_sats":21}` | `{"quick_zap_default_sats":21,"requires_pin":false}` | Strict bounds `1..=5_000` (`QUICK_ZAP_MAX_CONFIG_SATS`); `requires_pin = amount_sats > 1_000`. |
| `classify_payment_target` | `{"command":"classify_payment_target","target":"..."}` | `{"target_kind":"bolt11"\|"lightning_address"\|"lnurl_https"\|"spark_address"\|"bitcoin_l1","canonical_target":"...","embedded_amount_sats":null\|2100,"requires_pin":true\|false}` | Fail-closed `http://`, cross-network, non-Bitcoin rejection. |
| `create_receive_address` | `{"command":"create_receive_address","slot":"personal"\|"shop","rail":"bitcoin_l1"\|"spark"}` | `{"slot":"personal","rail":"bitcoin_l1","address":"bcrt1q..."}` | Decision A2 `WALLET_BACKUP_REQUIRED` gate; slot vault check. |
| `claim_community_lnurl_alias` | `{"command":"claim_community_lnurl_alias","slot":"personal"\|"shop","handle":"grace","set_active":false}` | Updated `ProfileSlotSnapshotDto` JSON | Decision A2 + active community Mode A/B check + Shop Spend PIN & 72h notice on Shop switch. |
| `select_active_lightning_address` | `{"command":"select_active_lightning_address","slot":"personal"\|"shop","source":"permanent_kijiji"\|"community_alias"}` | Updated `ProfileSlotSnapshotDto` JSON | Decision A2 + Shop Spend PIN + 72h anti-swap timestamp update (`SEC-P4S5-05`). |
| `format_escpos_receipt` | `{"command":"format_escpos_receipt","receipt":{...}}` | `{"escpos_base64":"...","byte_len":142}` | Tier-1 ESC/POS control-byte guard + `ErrorCode::ReceiptPiiViolation`. |
| `drain_received_zap_receipts` | `{"command":"drain_received_zap_receipts","slot":"personal"\|"shop"}` | `{"relayed_count":1,"receipt_ids":[...]}` | Extracts Spark `nostr_zap_receipt`, verifies locally, enqueues/relays Path 1 over `NIP-42` WS. |

> **Slot-Aware Extension on Existing Wallet Commands:** `CreateReceiveInvoice`, `ExecuteSendPayment`, and `ReconcilePendingPayment` accept an optional `#[serde(default)] pub slot: ProfileSlot` field (defaulting to `ProfileSlot::Personal`, 100% backward-compatible with all existing tests). Whenever `slot == ProfileSlot::Shop` on `ExecuteSendPayment`, Tier-1 `AppRuntime` unconditionally enforces `guard_slot_spend_pin(ProfileSlot::Shop)` and requires `confirmed_shop_wallet: bool == true` (default `false` -> rejected fail-closed with `ErrorCode::PinLockedCooldown` if unconfirmed!).

---

## 7. Bounded Blast-Radius Tier 1 / Tier 2 / Tier 3 File Manifest

Aligned strictly with [`docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`](BOUNDED_CONTEXTS_AND_TIER_MAP.md) §4 (zero unmapped paths; zero new Cargo or Dart dependencies):

### Tier 1 — Critical / Immutable (`HITL_REQUIRED` — Explicit Human Operator Approval Required Before Editing)
1. `crates/core-types/src/constants.rs` — `DEFAULT_PLATFORM_LNURL_DOMAIN` (with `DEFAULT_FALLBACK_LNURL_DOMAIN` alias), `DEFAULT_QUICK_ZAP_SATS = 21`, `ALLOWED_FIAT_PREFERENCES`.
2. `crates/core-types/src/error.rs` — Add `ErrorCode::ReceiptPiiViolation` (`"RECEIPT_PII_VIOLATION"`, `ADR-0006` §4.5 #2).
3. `crates/core-types/src/models.rs` — Add `ActiveLightningAddressSource`, `ReceiptDocument` (`#[serde(deny_unknown_fields)]`).
4. `crates/core-ports/src/domain.rs` — Add `FiatRateQuote`, `LiveSparkBalanceSnapshot`, `PrinterFaultKind`, and `ReceiptPrinterPort` sub-port under `BC-03`.
5. `crates/core-protocol-engine/src/handles_and_profiles.rs` — Align `resolve_effective_lnurl_domain` to permanent Kijiji default + add `resolve_optional_community_alias_domain`.
6. `crates/core-protocol-engine/src/commerce.rs` — Add `fiat_major_per_btc_to_sats_per_major_x100`, `classify_smart_send_target`, and `validate_quick_zap_default_sats`.
7. `crates/core-protocol-engine/src/receipt.rs` *(new)* + `crates/core-protocol-engine/src/lib.rs` — Tier-1 zero-I/O pure ESC/POS formatter, `0x1B`/`0x1D` control-byte guard, and `ErrorCode::ReceiptPiiViolation` validator.
8. `crates/adapter-wallet-spark/src/lib.rs` & `crates/adapter-wallet-spark/src/live_spark.rs` — Dual-domain handle tracking (permanent + optional community alias), Spark `list_fiat_rates()` / `list_fiat_currencies()`, on-chain/Spark receive addresses, `sync_balance_and_payments`, and `drain_received_zap_receipts()`.
9. `crates/app-runtime/Cargo.toml` & `crates/app-runtime/src/lib.rs` — Opt-in `live-spark-sdk` forwarding feature (`default = []` unchanged), independent Personal + Shop live Spark adapters, Spark rate refresh + 24-point local ring buffer, `wallet_prefs_v1`, Automatic Safe Fallback, and §6.2 `RuntimeCommand` handlers (`0` changes to C-ABI export count in `ffi_cabi.rs`).
10. `services/relay-server/src/startup_preflight.rs` & `services/relay-server/src/main.rs` — Fail-closed `PCA_PLATFORM_LNURL_NOSTR_PUBKEY` / `RelayServerConfig.platform_lnurl_nostr_pubkey` boot validation.

*(Note: `apps/client_flutter/android/app/src/main/AndroidManifest.xml` requires **zero** new location/scan permissions; if `BLUETOOTH_CONNECT` is not added until live Android BT transport wiring, it remains untouched in M2.3.)*

### Tier 2 — Core Domain & Infrastructure Adapters (Scoped PRs `<= 8` Files / `<= 300` LOC Each)
1. `crates/app-runtime/src/queries/mod.rs` — Additive fields on `WalletSnapshotDto`, `ProfileStateSnapshotDto`, `ProfileSlotSnapshotDto`, plus `RateHistoryPointDto`, `UnreadDmSenderSummaryDto` (zero plaintext!), `AgendaDayDto`, `HomeTileDto`, `HomeTilesSnapshotDto`.
2. `crates/test-doubles/src/lib.rs` — `MockReceiptPrinterAdapter` (injectable faults: `BluetoothDisabled`, `PrinterDisconnected`, `PaperOut`, `WriteTimeout`) + deterministic Spark fiat rate / zap receipt doubles.
3. `services/relay-server/src/ws_transport/mod.rs` — Update `handle_zap_receipt_9735` for `SEC-P4S5-02` dual-domain signer pinning (`platform_lnurl_nostr_pubkey` alongside `authoritative_lnurl_nostr_pubkey`).
4. `apps/client_flutter/lib/application/app_runtime_facade.dart` & `apps/client_flutter/lib/application/ffi_app_runtime_facade.dart` — Runtime-provided `platformLnurlDomain`, `HomeTile` models, Personal/Shop slot switching, fiat/Quick-Zap preferences, Smart Send classifier, receipt formatter wiring.
5. `apps/client_flutter/lib/application/receipt_printer/receipt_printer_service.dart` *(new)* — Isolated Dart `ReceiptPrinterPort` seam with zero-GPS Classic BT SPP readiness and graceful unpaired/Web fallback.

### Tier 3 — Presentation UI & L10n (Scoped PRs `<= 5` Files / `<= 150` LOC Each)
1. `apps/client_flutter/lib/presentation/tabs/home_tab.dart` — Modular `HomeTile` slot renderer, zero mockup data, zero DM plaintext preview, real `ClockPort` 7-day strip, conditional classroom & backup tiles.
2. `apps/client_flutter/lib/presentation/tabs/wallet_tab.dart` — Decluttered activity list (no `Settled` pills; keep `Pending Verification` & `Failed`), clean confirmation toast (no raw `trace_id`/invoice card), Lightning Address Copy+QR quick actions, tap-to-open receipt.
3. `apps/client_flutter/lib/presentation/screens/wallet_receipt_sheet.dart` *(new)* — Paper-style serrated digital receipt sheet + `Print Receipt` action wired to `ReceiptPrinterService`.
4. `apps/client_flutter/lib/presentation/screens/bitcoin_amount_sheet.dart` — Unified Smart Send + Clean Receive (Lightning QR default, On-Chain secondary tab) + mandatory `"Paying from Shop Wallet (<ShopName>)"` confirmation & Shop PIN gate.
5. `apps/client_flutter/lib/presentation/tabs/settings_tab.dart` — Fiat Currency override selector & Quick-Zap default setting (`21` default, `<= 1_000` no-PIN note, `<= 5_000` max) in `Settings -> Wallet`.
6. `apps/client_flutter/lib/presentation/app_shell.dart` & `apps/client_flutter/lib/presentation/widgets/master_chrome.dart` — Tap-to-hide balance toggle (`•••• sats`), Personal Espresso (`#1E1512`) vs. Shop Sun-Gold (`#F9C53D`) header switcher + explicit `SHOP WALLET · <ShopName>` badge, and confirmation toast presentation.

---

## 8. Offline Deterministic Verification & Test Matrix (`implementer` & `qa-strategist`)

All Stage 3 verification runs **100% offline** with injected `VirtualClock` & `SeededRng` (`0` real sleeps, `0` internet calls, `3/3` zero-flake):

| # | Test Suite / Gate | Exact Verification Assertions |
|---|---|---|
| **T1** | **Default-Feature Isolation & C-ABI Lock** | `just verify-r3-gate` passes `3/3` offline; `cargo tree --offline -e features -p app-runtime` contains **`0` `breez-sdk-spark`/`rustls`/`tokio-rustls`/`reqwest`** under `default = []`; `just check-prod-ffi-exports` confirms **exact `17` prod / `0` test** exports; `just check-spark-bitcoin-only` passes under `--features live-spark-sdk` (Docker/Linux `protoc` gate) confirming `Network::Regtest` lock & `live-spark-mainnet` OFF. |
| **T2** | **Single Swappable Platform Domain & Dual-Active Alias** | `core-protocol-engine` tests assert `resolve_effective_lnurl_domain` ALWAYS returns `(SharedFallbackDomain, DEFAULT_PLATFORM_LNURL_DOMAIN)` even when `NIP-11` advertises Mode A/B, while `resolve_optional_community_alias_domain` returns `Some((mode, domain))`; `app-runtime` tests assert Personal + Shop backup activation provisions `<handle>@<DEFAULT_PLATFORM_LNURL_DOMAIN>` first, claiming optional Community Alias keeps both live, Shop alias switch requires Shop PIN + sets 72h warning, and community leave/revocation triggers Automatic Safe Fallback + 1 calm notification; static lint confirms zero hardcoded `"rindingvijk.com"`/`"kijiji.app"` literals in Dart `lib/presentation/**` or `app_runtime_facade.dart` production checks. |
| **T3** | **Relay Dual-Domain `kind: 9735` Signer Pinning (`SEC-P4S5-02`)** | `services/relay-server` tests (SQLite & PostgreSQL parity) verify: (a) invalid/owner-colliding `PCA_PLATFORM_LNURL_NOSTR_PUBKEY` fails boot closed; (b) Path 1 `kind: 9735` signed by `platform_lnurl_nostr_pubkey` is accepted for a Permanent Kijiji Address with restricted-channel comments forced empty; (c) Mode A/B `kind: 9735` signed by `authoritative_lnurl_nostr_pubkey` is accepted for an active Community Alias; (d) self-signed or unpinned-signer `9735` fails closed with uniform `WALLET_ZAP_RECEIPT_INVALID`. |
| **T4** | **Spark Primary Fiat Rates, `INT-04` Bands & Ring Buffer** | `core-protocol-engine` & `app-runtime` tests verify `fiat_major_per_btc_to_sats_per_major_x100` rejects `NaN`/`inf`/`<= 0`; `VirtualClock` advances prove `<= 3600s` (`Fresh`), `3601s..=86400s` (`StaleAmberWarn`), `> 86400s` (`SuppressedSatsOnly24h` -> `fiat_minor = None`); ring buffer caps at `24` entries with `300s` min spacing; `< 2` samples yields `rate_delta_bps = None`; currency override allowlist (`KES`/`EUR`/`USD`/`TZS`/`UGX`/`BIF`/`PKR`/`SATS_ONLY`) & fallback to community `NIP-11` default. |
| **T5** | **Modular `Home` Tiles & Zero-Plaintext DM Privacy (`INV-M23-04`)** | Rust & Flutter widget tests prove: (a) `UnreadDmSenderSummaryDto` JSON & Home widget tree contain **0 bytes** of DM body text while showing unread count + sender names/avatars; (b) live community mode renders **0** fake `+2.4%`, **0** synthetic sparkline points when `< 2` samples, **0** hardcoded `10..16` dates (7-day strip anchored strictly to `VirtualClock` today), and hides `NextClassroomLesson` when `0` lessons exist; (c) `BackupRequired` tile disappears immediately after 3-word quiz. |
| **T6** | **Wallet Redesign, Personal/Shop Isolation & Paper Receipt + Printer Seam (`NEG-23`)** | Flutter widget + Rust tests verify: (a) tap-to-hide masks balance (`•••• sats`); (b) switching to Shop Wallet renders Sun-Gold `#F9C53D` + dark `#1E1512` ink + `SHOP WALLET · <ShopName>` badge, and outbound Shop send displays `"Paying from Shop Wallet (<ShopName>)"` and fails closed without Shop Spend PIN; (c) settled rows hide `Settled` pill while `Pending Verification` and `Failed` badges remain visible; (d) `WalletReceiptSheet` opens on completion and row tap, exposes `Print Receipt` wired to `ReceiptPrinterPort`, handles unpaired/Web fallback cleanly; (e) `format_escpos_receipt` blocks `0x1B`/`0x1D` injection and rejects PII/keys/tokens with `RECEIPT_PII_VIOLATION` while allowing structured `public_merchant_qr_text`; (f) `MockReceiptPrinterAdapter` faults (`BluetoothDisabled`, `PrinterDisconnected`, `PaperOut`, `WriteTimeout`) never roll back settled payments. |
| **T7** | **Unified Smart Send, Clean Receive & Quick-Zap Default** | Rust & Flutter tests verify all 5 target kinds (`BOLT11`, `lud16`, `https://` LNURL, `spark1`/`sparkrt1`, L1 `bc1`/`bcrt1`), hard-blocking `http://` LNURL (`NEG-03`), cross-network prefixes, L1 `< 546 sats` dust, and unconfirmed 72h merchant swaps; Receive sheet defaults to Lightning QR + Address with On-Chain secondary tab (both Decision A2 locked when unbacked); `Settings -> Wallet` Quick-Zap default persists (`21` default, `1..=5_000` bounds, `> 1_000` requires Spend PIN). |
