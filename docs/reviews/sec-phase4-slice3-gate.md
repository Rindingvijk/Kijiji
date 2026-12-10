# Phase 4 Slice 3 — Independent Security Gate Report (`security-auditor`)

- **Role:** `security-auditor` (`author != verifier`, strictly read-only inspection & re-verification)
- **Date (UTC):** `2026-12-10`
- **Final Exit Status:** **`PASS`** (`0` Critical, `0` High, `0` Medium, `0` Low open Slice 3 findings — initial veto on `SEC-P4S3-01`/`SEC-P4S3-02` lifted after full remediation)
- **Baseline:** `ecac332` -> Phase 4 Slice 3 (`crates/adapter-wallet-spark`, `crates/app-runtime` Spark FFI, `apps/client_flutter` Master-Shell v2 & live `RustFfiRuntimeFacade`)

---

## 1. Re-Verified Closure Matrix (`SEC-P4S3-01`..`10`)

| ID | Initial Severity | Final Status | Direct Verification Evidence (`file:line`) |
|---|---|---|---|
| **`SEC-P4S3-01`** | `High` (Blocking) | **CLOSED** | Removed `:pending` magic suffix stripping in `crates/adapter-wallet-spark/src/lib.rs:595-729` (fails closed); gated `set_settlement_mode` strictly behind `test-fault-injection` feature (`crates/adapter-wallet-spark/Cargo.toml:8-12`, `crates/app-runtime/Cargo.toml:16-19`); added `#[cfg(feature = "test-ffi-harness")] pca_runtime_set_settlement_mode_for_test` (`crates/app-runtime/src/ffi_cabi.rs:502-541`). |
| **`SEC-P4S3-02`** | `High` (Blocking) | **CLOSED** | `WalletSnapshotDto` (`crates/app-runtime/src/queries/mod.rs:25-66`, `crates/app-runtime/src/lib.rs:155-170, 237-250`) projects authoritative Rust `ClockPort` `now_unix`, `rate_fetched_at_unix`, and `available_balance_sats`; `apps/client_flutter/lib/application/rust_ffi_runtime_facade.dart:402-446, 599-616` consumes Rust timestamps directly (zero Dart `DateTime.now()` clock freeze); `fresh -> staleAmberWarn -> suppressedSatsOnly24h` proven in `apps/client_flutter/test/rust_ffi_parity_test.dart:565-614`. |
| **`SEC-P4S3-03`** | `Medium` | **CLOSED** | `RedactedPin` (`ZeroizeOnDrop` + `<REDACTED_PIN>`), custom redacted `RuntimeCommand::Debug`, and `target`/`label` zeroization (`crates/app-runtime/src/lib.rs:28-144, 296-297`); `impl Drop for SparkWalletAdapter` wiping session state (`crates/adapter-wallet-spark/src/lib.rs:140-144`). |
| **`SEC-P4S3-04`** | `Medium` | **CLOSED** | `AppRuntime::wallet(&self)` narrowed to `pub(crate)` (`crates/app-runtime/src/lib.rs:177-180`); dedicated `guard_wallet_native_active` (`crates/app-runtime/src/security/mod.rs:265-286`). |
| **`SEC-P4S3-05`** | `Medium` | **CLOSED** | `#` fragment rejected & trailing `/` normalized in `validate_https_lnurl_target`; dot-tricks rejected in `validate_lightning_address`; canonical BIP-173/350 `bech32::segwit::decode` checksum + witness length checks for `bc1q`/`bc1p` (`crates/adapter-wallet-spark/src/lib.rs:668-701, 842-863, 924-936`). |
| **`SEC-P4S3-06`** | `Medium` | **CLOSED** | Interior NUL-byte rejection in `_withCString` and `unlockSpendPin`; Dart staging buffers wiped via `fillRange(..., 0)` inside `finally` blocks (`apps/client_flutter/lib/application/rust_ffi_runtime_facade.dart:197-243, 521-523`). |
| **`SEC-P4S3-07`** | `Medium` | **CLOSED** | Decision A2 enforced fail-closed on `_openQrSheet` (`apps/client_flutter/lib/presentation/app_shell.dart:1162-1183`); `Settings -> Unlock` gated by `supportsDemoBackupUnlock` (`false` on live FFI; `completeDemoBackupUnlock()` still throws `StateError`). |
| **`SEC-P4S3-08`** | `Low` | **CLOSED** | `amountSats <= 0` and `mode` `0..255` bounds guards + `@visibleForTesting` annotations (`apps/client_flutter/lib/application/rust_ffi_runtime_facade.dart:171-562`). |
| **`SEC-P4S3-09`** | `Low` | **CLOSED** | `err['safe_detail']` + `traceId` parsed across FFI (`rust_ffi_runtime_facade.dart:698-746`); explicit non-color status badges (`Settled`, `Pending Verification`, `Failed`) in `WalletTabBody` (`apps/client_flutter/lib/presentation/widgets/tab_views.dart:1666-1843`). |
| **`SEC-P4S3-10`** | `Low` | **CLOSED** | `justfile:26-28, 48` enforces automated `check-prod-ffi-exports` (`0` test symbols in default-feature production `cdylib`) and 3× `test-ffi-harness` execution; `.gitignore:25-26` excludes `moodboard/`. |

---

## 2. Verified Boundaries & Binary Hygiene
- **Zero-GPS Weather (`SEC-P1-002`):** Strict 6-variant city-level `CityWeatherCode` enum (`Sunny`, `PartlyCloudy`, `Cloudy`, `Rainy`, `Windy`, `ClearNight`), zero lat/lon/GPS fields.
- **DAG Enforcement (`DAG-01`..`DAG-05`, `SEC-EXP-03`):** Zero `unsafe`/`println!`/I/O in `adapter-wallet-spark`; zero `dart:ffi` or `lib/core/security/**` imports in `lib/presentation/**`; `lib/features/workshop/**` strictly isolated with non-clickable plain-text AI rendering.
- **Asset EXIF/Metadata Check (`NEG-05`):** Binary scan confirmed all 16 bundled files in `apps/client_flutter/assets/{illustrations,stickers}/` contain `0` EXIF/GPS/XMP/IPTC metadata bytes.

## 3. Forward-Tracked Non-Blocking Items (Slice 4 / Stage 6)
- Replace offline BOLT11 stub formatting with real `breez-sdk-spark` Bitcoin-only SDK integration + mandatory `SEC-P3-05` CI Cargo feature-flag assertion (`default-features = false`, zero EVM/stablecoin features) and `CR-P3-07` out-of-Git `config.apiKey`.
- Stage 6: pin `infra/pdf-sandbox/Dockerfile` base image by `@sha256:` digest, run `check-prod-ffi-exports` on `--release` artifacts too, and aggregate Decision A5 merchant counters per shop pubkey.
