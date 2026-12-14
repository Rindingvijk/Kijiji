# Security Gate Audit Report — Phase 4 Finetune Round 2 + Real Nostr Market (`kind: 30402`)

- **Role:** `security-auditor` (strictly read-only independent verifier, `author != verifier`)
- **Date:** `2026-12-14`
- **Final Security Gate Verdict:** **`PASS`** (`0 Critical`, `0 High`, `0 Medium`, `0 Low` open findings; zero security vetoes)
- **Specs & Contracts Verified Against:**
  - `docs/architecture/NOSTR_MARKET_LISTINGS_30402.md`
  - `docs/design/FINETUNE_ROUND_2_UX_SPEC.md`
  - `docs/security/SECURITY_BASELINES.md`, `.agents/rules/10-security-invariants.md`, `.agents/rules/00-core-governance.md`
  - Accepted ADRs (`ADR-0002`–`ADR-0005`)

---

## 1. Control Verification Matrix

| Control Area | Outcome | Direct Code Evidence (`file:line`) |
|---|---|---|
| **`SEC-FT2-01` (BIP-173 Bech32 Polymod, Mainnet-Only, Anti-Spoofing, Rust HRP Cross-Check)** | **PASS** | `crates/adapter-wallet-spark/src/lib.rs:46-55, 784-859, 986-1020, 1268-1379`; `apps/client_flutter/lib/application/dm_payment_request_parser.dart:60-249, 315-398, 452-499`; `bitcoin_amount_sheet.dart:268-538, 997`; `private_dms_sheet.dart:140-174, 689-727` |
| **`SEC-FT2-02` (Relay `kind: 30402`, NIP-29 `#d` ACL, Decision A5 Spam Window)** | **PASS** | `crates/core-protocol-engine/src/commerce.rs:752-1054`; `services/relay-server/src/ws_transport/mod.rs:174, 275-307, 1343-1515, 2144-2241, 3576-3784`; `services/relay-server/src/live_revocation.rs` (untouched) |
| **`SEC-FT2-03` (Relocated External LN Address Revert, Shop PIN, 72h Notice, Web Guard, `lud16` Parity)** | **PASS** | `crates/adapter-wallet-spark/src/lib.rs:185, 322, 391-517, 775, 1255-1258`; `crates/app-runtime/src/lib.rs:1706-1780, 1978-2050`; `app_runtime_facade.dart:376-466, 2549-2575, 2674-2829`; `rust_ffi_runtime_facade.dart:2529-2576`; `settings_tab.dart:490-1067`; `profiles_settings_sheet.dart:1173-1206` |
| **`SEC-FT2-04` & `SEC-FT2-05` (Photo URI Pinning, BiDi, RAM Zeroization, Anti-Impersonation)** | **PASS** | `crates/core-protocol-engine/src/commerce.rs:40-46, 556-560, 661-747, 1041-1050`; `crates/app-runtime/src/lib.rs:564, 638, 778-787, 1362-1381, 2383-2407`; `app_runtime_facade.dart:606-660, 1904-1936, 2056-2114, 2506-2575`; `compose_sheets.dart:355-368, 466-606`; `market_tab.dart:114-137, 456-499`; `profiles_settings_sheet.dart:173-230` |
| **FFI Export Hygiene, `DAG-03`, Zero New Deps & PII/Debug Redaction** | **PASS** | `justfile:26-28` (`9` prod exports, `0` test symbols); `crates/app-runtime/src/ffi_cabi.rs`; `crates/app-runtime/src/lib.rs:424-442` (`<REDACTED_LISTING_FIELD>`); `0` Tier-3 forbidden imports in `lib/presentation/**`; `Cargo.toml`/`Cargo.lock`/`pubspec.yaml`/`pubspec.lock`/`migrations/**`/`.agents/**` untouched |

---

## 2. Prior Low Findings Closed in Delta Re-Verification

1. **`LOW-SEC-FT2-01` — CLOSED:** `_mainnetBolt11HrpPattern` (`dm_payment_request_parser.dart:120-122`) raised to `{0,14}` for 13-digit 1 BTC pico-BTC parity with Rust while enforcing unconditional BIP-173 Bech32 polymod and `1..=100_000_000` sats cap.
2. **`LOW-SEC-FT2-02` — CLOSED:** `FakeAppRuntimeFacade.lockAndWipeWebSession()` (`app_runtime_facade.dart:2570-2571`) clears `_priorPersonalCommunityHandle` and `_priorShopCommunityHandle` alongside `_listingPhotoCache.clearAndZeroize()`.
3. **`LOW-SEC-FT2-03` — CLOSED:** `handle_parameterized_replaceable_30402` (`ws_transport/mod.rs:3718-3784`) gates both `record_merchant_promo_broadcast` and `broadcast_authorized_event` strictly on `inserted_rows > 0`.

---

## 3. Final Verdict
- **Security Gate:** **`PASS`** (`0 Critical`, `0 High`, `0 Medium`, `0 Low`).
