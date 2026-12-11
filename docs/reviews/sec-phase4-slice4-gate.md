# Phase 4 Slice 4 — Independent Security Gate Review (`security-auditor`)

- **Verifier Role:** `security-auditor` (read-only independent audit; `author != verifier`)
- **Subagent Conversation ID:** `225e3fd2-bd09-4674-905a-8ba6bcbf7a7b`
- **Baseline Commit:** `1194bd1` (`feat(phase4-slice3): non-custodial Spark wallet adapter, Rust FFI facade & Flutter Master-Shell v2`)
- **Round 1 Verdict:** `BLOCKED` (Security Veto on `SEC-P4S4-01` & `SEC-P4S4-02` + `4` Medium + `3` Low findings)
- **Round 2 Final Exit Status:** **`PASS`** *(Round 1 Security Veto **LIFTED** — `0` Critical, `0` High, `0` Medium, `0` Low; all 9 findings independently verified closed)*

---

## 1. Scope & Target Paths Audited
- **Rust Tier-1 & Tier-2:** `Cargo.toml`, `Cargo.lock`, `justfile`, `crates/adapter-merchant-delegation/{Cargo.toml,clippy.toml,src/lib.rs,tests/merchant_delegation_tests.rs}`, `crates/adapter-wallet-spark/{src/lib.rs,tests/wallet_spark_tests.rs}`, `crates/core-redaction/src/lib.rs`, `crates/app-runtime/{Cargo.toml,src/lib.rs,src/security/mod.rs,src/ffi_cabi.rs,tests/runtime_parity_tests.rs}`.
- **Flutter Tier-2 & Tier-3:** `apps/client_flutter/lib/application/{app_runtime_facade.dart,community_models.dart,rust_ffi_runtime_facade.dart}`, `apps/client_flutter/lib/presentation/{app_shell.dart,widgets/{master_chrome.dart,tab_views.dart}}`, `apps/client_flutter/lib/presentation/tabs/{home,market,classroom,townsquare,workshop,wallet,settings}_tab.dart`, `apps/client_flutter/lib/presentation/screens/{sovereign_backup_sheet,compose_sheets,classroom_lesson_sheet,merchant_pos_sheet}.dart`, `apps/client_flutter/test/{rust_ffi_parity_test.dart,slice4_interactive_flows_test.dart}`.

---

## 2. Closure Verification Matrix (`SEC-P4S4-01` .. `SEC-P4S4-09`)

| ID | Round 1 Severity | Status | Direct `file:line` Verification Evidence |
|---|---|---|---|
| **`SEC-P4S4-01`** | **HIGH** | **CLOSED** | `crates/adapter-merchant-delegation/src/lib.rs:71-74, 99-105, 418-438, 445-529` requires `Arc<dyn EntropyPort>` (wired from `AppRuntime::new_with_entropy` at `crates/app-runtime/src/lib.rs:354`, backed by `OsCsprngEntropy` in production). Draws 16 bytes (128 bits) of CSPRNG output via `Zeroizing::new([0u8; 16])` for `pair_<32hex>` / `del_<32hex>`, stores only `Zeroizing<[u8; 32]>` SHA-256 digests, and zeroizes replaced delegations. |
| **`SEC-P4S4-02`** | **HIGH** | **CLOSED** | `crates/app-runtime/src/security/mod.rs:185-230` adds `loaded_vault_pubkey` (`KeystoreUnavailable` on Web/unloaded) and `guard_vault_owner_pubkey` (`RelayMembershipDenied`). `crates/app-runtime/src/lib.rs:371-409, 615-705` narrows `merchant_delegation` to `pub(crate)`, exposes read-only `merchant_delegation_snapshot` and caller-guarded `register_active_staff_offer`, and enforces vault-owner binding on `IssueStaffPairing`, `RevokeStaffDelegation`, `ClaimStaffPairing` (`claim_staff_pairing_checked` without burning code on mismatch), and `CreatePosInvoice` (`VerifiedMerchant` requires `caller_pk == shop_pubkey`; non-owner staff requires `staff_pubkey == Some(caller_pk)`). |
| **`SEC-P4S4-03`** | **MEDIUM** | **CLOSED** | `crates/core-redaction/src/lib.rs:114-125, 271-279, 402-428, 710-785`: `"delegation_token"` added to `classify_forbidden_key`; zero-ReDoS boundary-checked linear `contains_hex_prefixed_token` detects `"pair_"` and `"del_"` (`>= 16` hex chars) in Class 7 with 2 dedicated unit tests and zero false positives on benign prose. |
| **`SEC-P4S4-04`** | **MEDIUM** | **CLOSED** | `apps/client_flutter/lib/application/rust_ffi_runtime_facade.dart:546-556, 1259-1260, 1316-1320, 1431-1446` + `community_models.dart:116-132`: removes claimed pairing code immediately, clears `delegationToken` on revoke (`clearDelegationToken: true`), and unconditionally clears `_issuedPairingMeta`, `_trackedStaff`, `_rustPostZapDeltas`, and `_provisionedPubkey = null` in both `dispose()` and `lockAndWipeWebSession()`. |
| **`SEC-P4S4-05`** | **MEDIUM** | **CLOSED** | `apps/client_flutter/lib/presentation/screens/merchant_pos_sheet.dart:58, 75-76, 104, 118, 144-170, 187, 565-587`: restricts synthetic demo key strictly to `supportsDemoBackupUnlock == true`; live `RustFfiRuntimeFacade` requires explicit validated 64-char lowercase hex Staff Device pubkey input (`^[0-9a-f]{64}$`) and passes `widget.facade.activeShopPubkey`. |
| **`SEC-P4S4-06`** | **MEDIUM** | **CLOSED** | `crates/adapter-merchant-delegation/src/lib.rs:30-36, 261-294, 325-338, 473-510`: enforces `INT-04` 5 failed claims / 900s rate limit (`ErrorCode::RelayRateLimited`, checked before scanning, backward-clock-drift safe), prunes expired unclaimed records (zeroizing dropped entries), caps `MAX_PAIRING_RECORDS = 256`, and guards `i64::MAX` timestamp overflow. |
| **`SEC-P4S4-07`** | **LOW** | **CLOSED** | `crates/app-runtime/src/security/mod.rs:442-487` & `crates/app-runtime/src/lib.rs:826-835`: `sign_and_validate_egress_event` invokes `vault.sign_nostr_event_with_aux(..., entropy, trace_id)`. |
| **`SEC-P4S4-08`** | **LOW** | **CLOSED** | Rust transient entropy/hex/digest intermediates zeroized via `Zeroizing`; Flutter `sovereign_backup_sheet.dart:71, 84-91, 152, 169-183, 613-616` clears `_wordsResult = null` on quiz unlock and `dispose()`, clears `_nip49Card = null` on `dispose()`, and clears obscured `_pinController` after each attempt and on `dispose()`. |
| **`SEC-P4S4-09`** | **LOW** | **CLOSED** | `PublicInternational` discounts rejected in Rust (`app-runtime/src/lib.rs:777-785, 820-823`), `FakeAppRuntimeFacade` (`app_runtime_facade.dart:893-946`), and hidden in `compose_sheets.dart:71-73, 83, 196-205`. `FakeAppRuntimeFacade` enforces Web/A2/TTL/replay/wipe parity. `DAG-03` purity verified across all files in `lib/presentation/**`. |

---

## 3. Additional Controls & Gate Evidence
- **Base58Check Mainnet L1 Validation (`SEC-P3-05`, `CR-P4S3-08`):** Panic-free pure-Rust 25-byte Base58Check decode with constant-time double-SHA256 verification (`ct_eq_4`), strictly Mainnet `1...` (`0x00`) & `3...` (`0x05`), `< 546` sats dust rejection, testnet `m`/`n`/`2` rejection.
- **FFI Boundary & Production Exports:** All C-ABI strings validated against NUL bytes and zeroized in `finally`; `just check-prod-ffi-exports` passed (`3/3` required prod symbols present, `0` test-harness symbols in `app_runtime.dll`).
- **Offline Gate Run (`just verify-r3-gate`, Exit `0`, `1m16s`):** `5/5` hooks, `0` clippy warnings, `0` `lopdf`, `0` `dart analyze --fatal-infos` issues, `3× 59/59 = 177/177` Rust, `3× 33/33 = 99/99` Flutter, `0` flakes.

---

## 4. Non-Blocking Forward-Tracked Notes (Phase 4 Slice 5+)
1. **`NOTE-P4S4-01` (Multi-Device Relay Pairing):** When networked pairing over Community Relay lands in Slice 5+, bind pairing claims to a signed challenge from `staff_pubkey` over an authenticated local-community channel (never public international relays).
2. **`NOTE-P4S4-02` (Dart Immutable Strings):** Immediate clearing of UI controllers/state fields plus zeroization of FFI `List<int>` and native Rust `Zeroizing` buffers meets all Phase 4 baselines.

---

## 5. Final Gate Verdict
- **Exit Status:** **`PASS`** (Round 1 Security Veto **LIFTED**).
