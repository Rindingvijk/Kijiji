# Phase 5 Fase C — `GC5-05` Spark Regtest 12-Word Recovery Drill, `GC5-09` Reproducible APK & Live `getkijiji.com` Verification Report

- **Author / Verifier Role:** `qa-strategist` (independent verifier; `author != verifier`)
- **Date:** `2026-12-28`
- **Base Commit:** `7ef47f2160f1492b5bfc2ce89ec0cabfcc6d5515` (`7ef47f2`) + surgical `live_spark.rs` bugfix (`crates/adapter-wallet-spark/src/live_spark.rs`, authored by `FC1` implementer)
- **Governing ADRs:** `docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md` (§4.1 #2 Rev-2), `docs/adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md` (§18.4–§18.6)
- **R3.3 Redaction Attestation:** `0` BIP-39 mnemonics, `0` `nsec`/`ncryptsec`, `0` API keys or proxy shared secrets, `0` raw BOLT11/Spark/L1 addresses, `0` IP addresses, `0` personal PII. Cryptographic artifacts are represented strictly by scheme prefix + 12-hex SHA-256 prefix (`sha256_12`).
- **QA Gate Verdict:** **`PASS_WITH_CONDITIONS`** *(surgical `live_spark.rs` fix: **`PASS`**; `GC5-05` pre-`GC5-10` readiness: **`PASS_WITH_CONDITIONS`** pending the ~5-minute manual Lightspark Regtest faucet funded-spend cycle `B0 > 0` / `S1` / `S3` and `GC5-09` RC re-run after committing the `live_spark.rs` fix)*

---

## 1. Surgical Bugfix Verification (`crates/adapter-wallet-spark/src/live_spark.rs`)

Two defects uncovered during live `GC5-05` execution were fixed surgically inside `crates/adapter-wallet-spark/src/live_spark.rs` (1 file modified; `0` public C-ABI changes; `0` Cargo dependency changes) and independently verified:

1. **P0 Tokio Reactor Panic on Synchronous Non-Tokio FFI Threads (`L3086–L3155`):**
   - **Root Cause:** `tokio::time::timeout(timeout, fut)` was previously constructed outside `rt.block_on(...)`, which queries the calling thread's ambient Tokio timer driver and panics (`there is no reactor running`) when invoked from synchronous OS / Dart C-ABI FFI threads.
   - **Fix:** Refactored into `run_on_owned_runtime_raw_with_timeout` + `run_on_owned_runtime_raw`, constructing and awaiting `tokio::time::timeout(timeout, fut).await` strictly inside `rt.block_on(async move { ... })`.
   - **Regression Test (`L4853–L4902`):** `gc5_05_run_on_owned_runtime_raw_works_on_plain_non_tokio_sync_thread` asserts `tokio::runtime::Handle::try_current().is_err()` and deterministically verifies immediate `Ok(42)`, `SdkError::InvalidInput`, and bounded `25ms` timeout failing closed with `ErrorCode::WalletSspUnreachable` (`0.03s` PASS inside `pca-spark-verify:latest` `--features live-spark-sdk`).
2. **Instant Fail-Closed L1 `max_fee_sats: None` Pre-Check (`L2686–L2697`):**
   - **Fix:** Inside `sdk_bridge::execute_payment_with_fee_guard`, after `preflight_check_send_payment` and strictly before `self.sdk_ref(...)` / `sdk.prepare_send_payment(...)`, rejects `LiveSparkTargetKind::BitcoinL1` with `max_fee_sats.is_none()` immediately with `ErrorCode::WalletFeeExceedsCap` (`0` SSP network roundtrips).

### Independent Verification Matrix for `live_spark.rs` Fix

| Verification Surface | Command / Target | Exit Code | Observed Result |
| --- | --- | :---: | --- |
| **Host Offline Rust (`qa-strategist`)** | `SQLX_OFFLINE=true cargo test -p adapter-wallet-spark --offline` | `0` | **`26 passed; 0 failed; 0 ignored`** (`17` unit + `9` integration; `0` doc-test failures) |
| **Host Offline Rust (`qa-strategist`)** | `SQLX_OFFLINE=true cargo test -p app-runtime --offline` | `0` | **`129 passed; 0 failed; 0 ignored`** (`89` unit + `17` + `6` + `2` + `15` integration) |
| **Host Offline Clippy (`qa-strategist`)** | `SQLX_OFFLINE=true cargo clippy -p adapter-wallet-spark -p app-runtime --all-targets --offline -- -D warnings` | `0` | **`0` warnings / `0` errors** |
| **Host Spark Bitcoin-Only Audit (`qa-strategist`)** | `node scripts/check_spark_bitcoin_only.mjs` | `0` | **`PASS`** (4-gate audit: 6 unconditional `Config` locks + validated `lnurl_domain`, `0` Mainnet leak) |
| **Linux Docker (`pca-spark-verify:latest`, `2026-12-28`)** | `cargo test -p adapter-wallet-spark --features live-spark-sdk` | `0` | **`33/33` PASS** (`24` lib incl. `gc5_05_run_on_owned_runtime_raw_works_on_plain_non_tokio_sync_thread` in `0.03s` + `9` integration) |
| **Linux Docker Clippy (`pca-spark-verify:latest`, `2026-12-28`)** | `cargo clippy --all-targets -D warnings` across `adapter-wallet-spark --features live-spark-sdk`, `app-runtime --features live-spark-sdk`, `app-runtime --features live-spark-mainnet --lib` | `0` | **`0` warnings / `0` errors** across all 3 live-SDK targets |

---

## 2. Live `GC5-05` Spark Regtest 12-Word Recovery Drill (`2026-12-28`)

- **Network & Safety Lock:** Strictly `LiveSparkNetwork::Regtest` (`--features live-spark-sdk`; **`0` real Mainnet sats**).
- **Duration:** `27.7s` live execution inside `pca-spark-verify:latest`.

| Step (`ADR-0006 §18.5 #3`) | Status | Redacted Observed Evidence |
| --- | :---: | --- |
| **`[CHECK 0]` Compile-Time Safety Gates** | **PASS** | `live_spark_sdk=true`, `live_spark_mainnet=false` confirmed before runtime initialization. |
| **`[STEP 1A–1C]` Device A Provisioning, Decision A2 Lock & Backup Quiz** | **PASS** | Fresh Device A provisioned with OS CSPRNG MSK & entropy (`pubkey_sha256_12=2b44d968ad0e`). Decision A2 Zero-Custody-Init guard rejected `SyncWalletBalance`, `CreateReceiveAddress(spark)`, and `CreateReceiveInvoice` with `WALLET_BACKUP_REQUIRED` while `LockedUnbacked`. 3-word quiz transitioned `LockedUnbacked -> Active`. NIP-49 backup card exported strictly in RAM; `Debug` redaction verified as `WalletMnemonicWords(<REDACTED_MNEMONIC>)`. |
| **`[STEP 2A–2B]` Live Regtest SSP Sync & Receive Artifacts** | **PASS** | Live Breez Spark Regtest SSP sync succeeded (`backend_mode=live_spark_regtest`, `live_spark_connected=true`, `spark_sync_error=None`, `balance_sats=0`). Generated live Regtest receive artifacts: Spark (`sparkrt1`, `sha256_12=78402bf5ecd3`), On-Chain L1 (`bcrt1`, `sha256_12=7d8c3f30252b`), BOLT11 (`lnbcrt`, `sha256_12=bc11aca1407a`). |
| **`[STEP 3]` Live SSP Quotes, L1 Fee/Dust Guards & Idempotency Persistence** | **PASS** | Live Regtest SSP `PreparePaymentQuote` succeeded against live Peer Device P targets: Spark `500 sats -> 0 sat fee (0 bps)`, Lightning `1,000 sats -> 5 sat fee (50 bps, max_fee_sats_default=25)`. Live `ExecuteSendPayment(L1, max_fee_sats=None)` failed closed instantaneously with `WALLET_FEE_EXCEEDS_CAP` (`0` broadcast). L1 `> 20%` Cooperative-Exit guard verified (`35%` unconfirmed -> `WALLET_DUST_EXIT_WARNING`; confirmed -> `Ok`; `fee > max_fee_sats` -> `WALLET_FEE_EXCEEDS_CAP`). Crash-safe `payment_idempotency_personal_v1` write-ahead persistence, 128-entry saturation, replay binding, and `NotFound` recovery verified in `sec_fc_02_payment_idempotency_store_persistence_saturation_eviction_and_not_found_recovery` + Device A encrypted SQLite cold-restart hydration & live SSP reconnect (`connected=true`). |
| **`[STEP 4–5]` Complete Wipe & Clean Device B Deterministic 12-Word Recovery** | **PASS** | Complete wipe of Device A storage verified (`0` SQLite files, `0` Spark SDK directory files remaining). Clean Device B executed `ImportSovereignAccount` using ONLY the 12-word BIP-39 phrase + NIP-49 backup card + passphrase, recovering exact **`pubkey_sha256_12=2b44d968ad0e`** (`wallet_backup_state=ACTIVE`), live `SyncWalletBalance` (`connected=true`, `balance_sats=0`), **bit-for-bit identical Spark Regtest receive address (`spark_addr_sha256_12=78402bf5ecd3 == Device A`)**, and fresh live `lnbcrt` invoice (`sha256_12=17364cc89279`). |
| **`[STEP 2/3/6 — Funded Delta]` Manual Faucet Funded Balance (`B0 > 0`) & Spends (`S1`, `S3`)** | **CONDITION (PRE-`GC5-10`)** | Lightspark's Regtest faucet (`https://app.lightspark.com/faucet`) is a manual web UI with no unauthenticated programmatic REST API. Live funded Regtest balance sync (`B0 > 0`), funded outbound spend (`S1`), and post-recovery Device B outbound spend (`S3`) remain a mandatory ~5-minute manual Human verification item (via Regtest sideload APK or CLI) prior to Human-approved `GC5-10` Mainnet Go-Live. |

---

## 3. Live Hostnet VPS Platform Verification (`getkijiji.com` & `docs.getkijiji.com`, `2026-12-28`)

- **Deployed Container Tag:** `pca-relay-server:7ef47f2` (`PCA_SERVER_MODE=platform_nip05`).
- **TLS & Edge Surface Isolation:** Let's Encrypt TLS active on `https://getkijiji.com` and `https://docs.getkijiji.com`; external `404` verified on `/healthz`, `/readyz`, `/admin`, `/ws`, and `/` on `getkijiji.com`.
- **Live End-to-End Rust Client NIP-05 Roundtrip:** Production `AppRuntime` (`SyncPlatformNip05` / `ReleasePlatformNip05`, BIP-340 `NIP-98` + pure-Rust SSRF-pinned TLS 1.3) passed live end-to-end against `https://getkijiji.com`:
  - `PUT (opt-in)` -> `GET /.well-known/nostr.json` exact pubkey match -> `PUT (opt-out)` -> `GET {"names":{}}` -> `DELETE` -> `GET {"names":{}}` (`0` test rows left in SQLite).
- **Operational Timers:** `kijiji-platform-backup.service` and `kijiji-platform-healthcheck.service` (`warnings=0 criticals=0`) timers active.
- **Open Non-Blocking Advisories (Tracked Pre-Production):**
  1. Breez Reverse Proxy shared secret (`X-Breez-Reverse-Proxy-Shared-Secret`) pending email reply from Breez before enabling live `@getkijiji.com` LNURL proxy routing.
  2. Hostnet Acronis Backup activation + password rotation pending Human Operator execution in Hostnet portal.
  3. Starlight inline theme/sidebar `<script>`/`<style>` CSP refinement follow-up on `https://docs.getkijiji.com`.

---

## 4. Live `GC5-09` Hermetic `--network=none` Dual-Container Spark Regtest FOSS APK Evidence (`7ef47f2`, `2026-12-28`)

- **Approved Size Policy:** Founder-approved Option B (`<= 50 MiB` per ABI with `useLegacyPackaging=false` for 16 KiB Android page alignment + live Spark Rust SDK).

| ABI Artifact | Dual-Build Parity (`build_A` == `build_B`) | Size & Packaging | Security & FFI Audit |
| --- | --- | --- | --- |
| `foss-arm64-v8a-unsigned.apk` | `SHA-256(A) == SHA-256(B) == 460b1561b4cd9b44fd3749487104c994a073a9c150a66a4215412e8a9b670e78` | **`44.38 MiB`** (`<= 50 MiB`), `useLegacyPackaging=false` | `0` GMS/FCM, unsigned, **`ELF64 17 prod / 0 test`** |
| `foss-armeabi-v7a-unsigned.apk` | `SHA-256(A) == SHA-256(B) == c7ddd19b3b09679f16fc9746d9f1e59c45e88d3bb6165b8410c3dcce46db31af` | **`37.43 MiB`** (`<= 50 MiB`), `useLegacyPackaging=false` | `0` GMS/FCM, unsigned, **`ELF32 17 prod / 0 test`** |

---

## 5. Pre-`GC5-10` Release Conditions & Sign-Off Summary

- **Surgical `live_spark.rs` Bugfix QA Verdict:** **`PASS`** (`0` defects; offline `adapter-wallet-spark` `26/26`, `app-runtime` `129/129`, Clippy `-D warnings` `0` warnings, `check_spark_bitcoin_only.mjs` `PASS`, Docker `live-spark-sdk` `33/33` + `0` Clippy warnings).
- **Aggregate `GC5-05` + `GC5-09` Pre-`GC5-10` Verdict:** **`PASS_WITH_CONDITIONS`**
  1. **Condition `GC5-05-C1` (Manual Regtest Faucet Spend Proof):** Prior to `GC5-10` Mainnet Go-Live, Human Operator funds Device A via `https://app.lightspark.com/faucet` (`B0 > 0`), executes outbound Regtest spend `S1`, wipes/recovers Device B from the 12-word phrase, confirms exact balance parity `B1`, and executes post-recovery spend `S3` (~5-minute manual check; append redacted pass confirmation to this log).
  2. **Condition `GC5-09-C1` (RC Reproducible APK Re-Run):** Re-execute the hermetic dual `--network=none` `GC5-09` build on the Release Candidate commit containing the `live_spark.rs` bugfix before air-gapped signing (`Q5`) and Human-approved `GC5-10` Mainnet Go-Live.
