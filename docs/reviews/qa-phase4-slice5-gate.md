# Phase 4 Slice 5 — Independent QA Gate Review (`qa-strategist`)

- **Verifier Role:** `qa-strategist` (read-only independent verification; `author != verifier`)
- **Subagent Conversation ID:** `f1411937-7d55-407a-bfd2-35d67d385ef9`
- **Baseline Commit:** `32d5b91`
- **Round 1 Verdict:** `PASS_WITH_CONDITIONS` (`QA-P4S5-01`..`QA-P4S5-04`)
- **Round 2 Final Exit Status:** **`PASS`** *(`0` Blocking, `0` Medium, `0` Low; all prior conditions verified CLOSED)*

---

## 1. Independent Execution Results (Pillars R3.2 & R3.5 — Offline, Zero Flakes)
- **`just verify-r3-gate`** (independent `qa-strategist` run, duration `1m38s`, exit **`0`**, `0` warnings, `0` skips, `0` flakes):
  - `node --test .agents/hooks/guard.test.mjs`: **`5/5 passed`**
  - `cargo clippy --workspace --all-targets --offline -- -D warnings`: **`0 warnings`**
  - `cargo clippy -p app-runtime --features test-ffi-harness --all-targets --offline -- -D warnings`: **`0 warnings`**
  - `just check-zero-lopdf`: **`PASS: 0 lopdf deps in services/relay-server (SEC-P3-03)`**
  - `just check-prod-ffi-exports`: **`PASS: all 8 required production FFI symbols present and 0 test-harness symbols in target\prod-verify\debug\app_runtime.dll`**
  - `dart analyze --fatal-infos`: **`No issues found!`**
  - **3× `cargo test --workspace --offline`**: **`71/71 × 3 = 213/213 passed`**
  - **3× `cargo test -p app-runtime --features test-ffi-harness --offline`**: **`13/13 × 3 = 39/39 passed`**
  - **Combined 3× Rust:** **`84/84 × 3 = 252/252 passed`, `0` flakes**
  - **3× `flutter test --no-pub --concurrency=4`**: **`44/44 × 3 = 132/132 passed`, `0` flakes**
- **`cargo check --workspace --offline`**: exit **`0`**, `0 warnings`.

---

## 2. True PE32+ Production Default-Feature Export Inspection
- **`target/prod-verify/debug/app_runtime.dll`** (`PE32+`, `expRva=0x541000`, `expSize=696`):
  - **Exact `16` production exports (`0` leaked test-harness symbols):** `pca_runtime_alloc_bytes`, `pca_runtime_complete_backup_quiz`, `pca_runtime_complete_shop_backup_quiz`, `pca_runtime_dispatch_json`, `pca_runtime_drop`, `pca_runtime_free_bytes`, `pca_runtime_free_string`, `pca_runtime_get_backup_words_json`, `pca_runtime_get_shop_backup_words_json`, `pca_runtime_new`, `pca_runtime_provision_native`, `pca_runtime_provision_shop`, `pca_runtime_query_private_dms_json`, `pca_runtime_query_profile_state_json`, `pca_runtime_query_townsquare_feed_json`, `pca_runtime_query_wallet_snapshot_json`.
- **`target/debug/app_runtime.dll`**: exact `20` exports (same `16` production + `4` `#[cfg(feature = "test-ffi-harness")]` symbols).

---

## 3. Finding Closure Verification (`QA-P4S5-01`..`QA-P4S5-04`)

| ID | Round 1 Severity | Status | Verified Direct Evidence (`file:line`) |
|---|---|---|---|
| **`QA-P4S5-01`** | Medium | **CLOSED** | `rust_ffi_runtime_facade.dart:1785-1813` displays `reserved_lud16` while keeping `nip05 == null` during `RESERVED_PENDING_BACKUP`; `rust_ffi_parity_test.dart:1141-1149, 1188-1325, 1424-1518` verifies locked `loadOwnProfile`, dual-vault Shop C-ABI isolation, and mounted live-FFI `ProfilesSettingsSheet` end-to-end (reserved -> 3-Word Quiz -> `Active · Spark Wallet Bound`). |
| **`QA-P4S5-02`** | Medium | **CLOSED** | `tests/neg_suites/tests/neg_15_handles_profiles_and_zaps.rs`: verifies 30d cooldown block (`mamagrace` & `m4magrac3`) + post-expiry allow, `"lnurl_nostr_pubkey"` rejection (`400`), `active -> reserved_pending_backup` downgrade rejection (`409`), idempotent Shop PUT timestamp stability, 7d expired reservation eviction, `kind: 0` reserved-handle `WALLET_BACKUP_REQUIRED` + stale backdated rejection, non-zappable `kind: 1059`/`30024` rejection on `9735`, Sovereign Import mismatched `9734` relay rejection, loopback rightmost-XFF `429` (`1` limiter entry), and live `TcpListener` `ConnectInfo` test. |
| **`QA-P4S5-03`** | Low | **CLOSED** | `rust_ffi_runtime_facade.dart:2351-2431` cold-cache safe normalized-host `_canonicalWssHost` guard blocking `wss://kimbo.bitcoinbabies.org:443/` verified in `rust_ffi_parity_test.dart:1520-1567`. |
| **`QA-P4S5-04`** | Low | **CLOSED** | `crates/adapter-relay-sync/tests/relay_sync_bridge_tests.rs:396-614` verifies live mid-stream `NEG-13` `CLOSED`-before-`EVENT` revocation directly over an open `AppRuntimeRelaySyncBridge`; `crates/adapter-admission/tests/admission_tests.rs:108-120, 269-360` verifies exact `+3600s` TTL, self-vouch rejection, `ProbationMember` voucher rejection, `.example` host guard, and 512-cap enforcement. |

---

## 4. Final Gate Verdict
- **Exit Status:** **`PASS`** (`0` Blocking, `0` Medium, `0` Low; `1` informational note `QA-P4S5-05`).
