# Code Review Gate Report — Phase 4 Finetune Round 2 + Real Nostr Market (`kind: 30402`)

- **Reviewer:** `code-reviewer` (independent, strictly read-only, `author != verifier`)
- **Date:** `2026-12-14`
- **Initial Round Verdict:** `BLOCKED` (`3` High: `CR-FT2-01`, `CR-FT2-02`, `CR-FT2-03`; `3` Medium: `CR-FT2-04`, `CR-FT2-05`, `CR-FT2-06`; `3` Low: `CR-FT2-07`..`09`)
- **Post-Remediation Re-Verification Verdict:** **`PASS`** (`0` open findings; all 9 findings verified `RESOLVED` with zero regressions)

---

## 1. Remediation Verification Table

| Finding | Severity | Remediation Site (`file:line`) | Verification Outcome |
|---|---|---|---|
| **`CR-FT2-01`** | High | `apps/client_flutter/lib/presentation/widgets/qr_code_view.dart:38-86, 181-210`; `test/finetune_round2_ux_test.dart:540-694, 2042-2061` | **RESOLVED** — Consistent `.roundToDouble()` `moduleBoundary` guarantees zero sub-pixel hairlines AND preserves `>= 1.0 px` 1-module white gaps across V17 finder rings & timing patterns at `148/152/156/168` px. |
| **`CR-FT2-02`** | High | `apps/client_flutter/lib/application/app_runtime_facade.dart:618-660, 1904-1936, 2055-2124, 2554, 2570-2571`; `market_tab.dart:114-137` | **RESOLVED** — Pre-copy size guard, MRU promotion without in-place live buffer zeroization, dynamic `_hydrateListingPhoto` resolution on `FakeAppRuntimeFacade`, `sanitizedBytes` zeroized in `finally`, and storefront `errorBuilder` on `Image.memory`. |
| **`CR-FT2-03`** | High | `crates/app-runtime/src/lib.rs:1992-1997, 2448-2604`; `test/rust_ffi_parity_test.dart:1927-1985` | **RESOLVED** — `publish_profile_metadata_inner` falls back to `member_<pk8>` when `rec.handle.trim().is_empty()` after `Unclaimed` BYO reset; verified by Rust unit test + live FFI parity test. |
| **`CR-FT2-04`** | Medium | `services/relay-server/src/ws_transport/mod.rs:2158-2208`; `crates/adapter-relay-sync/tests/market_listings_30402_e2e.rs:908-1117` | **RESOLVED** — Decision A5 SQL selects `kind` and requires `row_kind == 30402` inside `is_same_d_update`; verified by real-relay E2E test. |
| **`CR-FT2-05`** | Medium | `apps/client_flutter/lib/application/dm_payment_request_parser.dart:120-122, 134, 159, 343-346, 368-375` | **RESOLVED** — 15-digit HRP (`{0,14}`), `raw.length >= 20`, `>= 12` data+checksum chars (1:1 Rust parity), and leading-dot `.00001 BTC` spoof detection. |
| **`CR-FT2-06`** | Medium | `apps/client_flutter/lib/presentation/screens/compose_sheets.dart:569-584` | **RESOLVED** — Canonicalizes fiat strings from `fiatMinor` (stripping leading zeros / trailing `.00`) and falls back to `SAT` when `fiatMinor < 100`, guaranteeing parity with Rust `is_valid_price_amount_str`. |
| **`CR-FT2-07`** | Low | `services/relay-server/src/ws_transport/mod.rs:276-307, 4406-4475` | **RESOLVED** — Prunes empty `Vec<i64>` keys from `merchant_promo_broadcasts_24h` on read and write. |
| **`CR-FT2-08`** | Low | `apps/client_flutter/lib/presentation/screens/profiles_settings_sheet.dart:173-226` | **RESOLVED** — Unconditionally zeroizes `picked?.bytes` in `finally`. |
| **`CR-FT2-09`** | Low | `apps/client_flutter/lib/presentation/screens/bitcoin_amount_sheet.dart:2302-2334, 2566-2587` | **RESOLVED** — `_stripLightningScheme` prevents any double `LIGHTNING:` QR prefix. |

---

## 2. Architecture, Boundaries & Final Verdict
- Verified `DAG-01`..`DAG-05`: zero `unwrap()`/`expect()` in non-test Rust, zero `SystemTime::now()` outside OS `ClockPort`, zero `println!`/`dbg!`, zero `MutexGuard` held across `.await`, zero `DAG-03` forbidden imports in `lib/presentation/**`, zero unauthorized manifest/migration/rule modifications.
- **Final Verdict:** **`PASS`**.
