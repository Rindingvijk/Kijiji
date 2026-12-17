# Milestone 2 — Slice M2.1 Technical Contract: Live Android Native FFI Runtime, Keystore/StrongBox Wrapping, Encrypted Local SQLite & `FLAG_SECURE`

- **Document ID:** `ARCH-M2S1-001`
- **Status:** `Round 2 Revised (SEC-M21-01..06 & QA-M21-01..05 Closed — Ready for Verifier Re-Check & Human Tier-1 HITL Sign-Off)`
- **Owner Role:** `architect` (`docs/architecture/**` — zero source/manifest edits in this spec)
- **Date:** `2026-12-17`
- **Baseline:** Commit `c953f88` (Milestone 1A + Milestone 1B `bb-kimbo-relay-01` live; `ADR-0002`–`ADR-0006` `Accepted`)
- **Governing Contracts:** [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md), [`ADR-0006`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md), [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](BOUNDED_CONTEXTS_AND_TIER_MAP.md)

---

## 0. Scope & Non-Negotiable Invariants

Slice M2.1 replaces the in-memory `FakeAppRuntimeFacade` placeholder on native Android (`apps/client_flutter/lib/main.dart:35-37`) with the compiled Rust `cdylib` (`libapp_runtime.so`), hardware-backed Android Keystore/StrongBox key wrapping, durable `XChaCha20-Poly1305` local SQLite persistence, and default-ON `FLAG_SECURE` protection:

1. **Zero C-ABI Export Bloat (`SEC-P4S6-SPEC-07`):** Production exports stay strictly locked at the exact **17** audited `pca_runtime_*` symbols in `scripts/check_prod_ffi_exports.mjs:20-38` (`17 prod / 0 test / 0 undeclared`).
2. **Zero New External Dependencies (`QA-M21-04`):** `crates/app-runtime/Cargo.toml` wires ONLY already-locked workspace crates: `sqlx = { version = "0.8", default-features = false, features = ["runtime-tokio", "sqlite"] }`, `tokio = { version = "1", default-features = false, features = ["rt", "sync"] }`, `chacha20poly1305 = "0.10"`, and workspace `hmac`, `sha2`, `zeroize` (**`0` new external crates/versions in `Cargo.lock`** — only workspace edge updates; **`0` new packages in `pubspec.yaml`**; `0` GMS/Firebase; `0` GPS/location permissions).
3. **Strict Surface & Layer Isolation (`DAG-03`, `DAG-04`, `SEC-M21-06`):** Web (`kIsWeb`) compiles **zero** `dart:ffi`/`dart:io` imports, keeps `FakeAppRuntimeFacade` / `?pos_display=...`, and enforces `0` browser seed storage. Raw `MethodChannel` clients (`key_custody`, `screen_security`) live strictly inside **Tier-1 `apps/client_flutter/lib/core/security/`**, consumed by Tier-2 `lib/application/`, keeping Tier-3 `lib/presentation/**` free of `dart:ffi` and `lib/core/security/**`.
4. **Deferred to Slice M2.2 (`QA-M21-02`):** `wallet_contacts` and Lightning handle / BYO Rust-side persistence are explicitly deferred to **Slice M2.2**; Slice M2.1 focuses strictly on Personal + Shop Vault custody, backup state, PIN backoff, `nostr_backup_confirmed`, community/profile state, and `merchant_payout_pins`.

---

## 1. Zero-Bloat FFI Boot, Zero-String MSK & Storage Contract (`crates/app-runtime`)

All storage initialization and vault hydration routes through existing **`pca_runtime_new(0)`** + **`pca_runtime_dispatch_json`** (`crates/app-runtime/src/ffi_cabi.rs:203,578`) — adding **0** C-ABI symbols.

### 1.1 `RuntimeCommand::ConfigureNativeStorage` & Zero-String Byte Transfer (`SEC-M21-03`)

Add one strict variant (`#[serde(deny_unknown_fields)]`, serde wire tag `"command": "configure_native_storage"`):

```rust
/// Zeroizing, NON-CLONE 64-char hex wrapper for transient 32-byte Master Storage Key (`SEC-M21-03`).
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedMskHex(String); // fmt::Debug -> "<REDACTED_MSK>"; Clone FORBIDDEN!

ConfigureNativeStorage {
    db_path: String,
    storage_root_dir: String,
    master_storage_key_hex: RedactedMskHex,
}
```

- **Zero-String Dart -> Rust Transfer (`SEC-M21-03`):** Remove `Clone` from `RedactedMskHex` (and drop unused `Clone` on `RuntimeCommand` so MSK hex is never copied in Rust RAM). In Dart, **forbid `jsonEncode` or immutable `String` hex conversion for the MSK**: assemble the JSON UTF-8 payload byte-for-byte directly into a mutable `Uint8List` (writing lowercase ASCII hex nibbles from `mskBytes`), pass it via a new internal Dart helper **`RustAppRuntimeLibrary.dispatchUtf8Bytes(Pointer<Void> handle, Uint8List cmdUtf8, String traceId)`** calling existing `pca_runtime_dispatch_json` (`0` new C-ABI exports!), and unconditionally zeroize BOTH `mskBytes` and `cmdUtf8` inside `finally` on both `Ok` and `Err`.

### 1.2 Fail-Closed Execution, Hydration & Write-Through Rules (`SEC-M21-02`, `QA-M21-02`)

1. **Web Rejection (`DAG-04`) & One-Shot Lock:** If `self.security.is_web_surface()` is `true`, fail closed (`ErrorCode::KeystoreUnavailable`, `0` disk I/O). Permitted **strictly once** per `AppRuntime` handle and **only while both `vault` and `shop_vault` are `None`**; any repeat or post-provision call fails closed (`KeystoreUnavailable`).
2. **MSK Validation, Zeroization & Zero Echo (`SEC-M21-03`):** Decode `master_storage_key_hex` strictly as 64 lowercase hex chars -> `Zeroizing<[u8; 32]>` (rejecting `[0u8; 32]` or invalid hex with `KeystoreUnavailable`). Unconditionally zeroize `master_storage_key_hex` and decoded intermediates on `Ok` & `Err`. `RuntimeCommand::fmt::Debug` redacts `db_path`, `storage_root_dir` (`"<REDACTED_PATH>"`), and `master_storage_key_hex` (`"<REDACTED_MSK>"`); **never echo** `master_storage_key_hex`, `db_path`, or `storage_root_dir` in any `DomainError.safe_detail`. Add `master_storage_key`, `master_storage_key_hex`, `storage_wrap_key`, and `msk=` to **BOTH** Stage-1 `crates/core-redaction` (`classify_forbidden_key`, `scrub_text_value`, `contains_secret_hex64`) **AND** Stage-2 `infra/compose/otel-collector.yaml`.
3. **Atomic Storage Install & Validated Hydration (`SEC-M21-04`, `SEC-M21-05`):** Change `AppRuntime.persistence` (`crates/app-runtime/src/lib.rs:782`) to `RwLock<Arc<dyn LocalPersistencePort>>` alongside dedicated vault store handle `vault_store: RwLock<Option<Arc<SqlitePersistenceStore>>>` (preserving `new` / `new_with_entropy` / `new_with_ports` signatures). Open `SqlitePersistenceStore` with injected `Arc<dyn ClockPort>` + `Arc<dyn EntropyPort>`, apply embedded `migrations/client_sqlite/0001_init.sql`, and hydrate:
   - Personal (`"vault_personal"`) & Shop (`"vault_shop"`) sealed records strictly via `SqlitePersistenceStore::unseal_vault` (`Zeroizing<Vec<u8>>`) -> `SeparatedKeyVault::from_persisted_record(...)` (`crates/core-custody`), which cryptographically validates: BIP-39 12-word checksum, derived `nostr_secret -> nostr_pubkey_hex64` match, `shop_pubkey != personal_pubkey`, non-zero `pin_hash`, `ZeroizeOnDrop` on all deserialization structs, and **forces `pin_session = None` (LOCKED)** while preserving `backup_state`, `nostr_backup_confirmed`, `failed_pin_attempts`, and `pin_locked_until`.
   - Durable non-custody state (`"app_state"`: `profiles`, `communities`) and `"merchant_payout_pins"`.
4. **Non-Secret Response DTO (`RuntimeCommandResponse::Ok { message }` JSON):**
   `{"storage_configured":true,"has_personal_vault":bool,"has_shop_vault":bool,"personal_backup_state":"LOCKED_UNBACKED"|"ACTIVE","shop_backup_state":"LOCKED_UNBACKED"|"ACTIVE"}`.
5. **Zero Fund-Loss Guard, Write-Through & `LockAndWipeSession` Parity (`SEC-M21-02`, `QA-M21-02`):**
   - **Overwrite Guard:** `provision_native_account` / `provision_shop_account` MUST fail closed with `ErrorCode::KeystoreUnavailable` if the target vault already exists in RAM **OR** on disk in `SqlitePersistenceStore` (`"vault_personal"` / `"vault_shop"`).
   - **Write-Through Completeness:** Atomically persist through `SqlitePersistenceStore` before returning on: `provision_native_account`, `complete_backup_quiz`, `provision_shop_account`, `complete_shop_backup_quiz`, `ExportNostrBackupCard` (`nostr_backup_confirmed`), Spend PIN verification **and** failed Spend PIN attempts (**persisting incremented `failed_pin_attempts` & `pin_locked_until` strictly BEFORE returning `Err(PinLockedCooldown)`!**), `PublishProfileMetadata`, `JoinCommunityWithInvite`, and `SwitchActiveCommunity`.
   - **`LockAndWipeSession` Parity (`SEC-P4S5-05` / `NEG-09`):** Preserves exact RAM vault zeroization (`*vault = None`, `*shop_vault = None`), wipes volatile feeds/DMs/caches, and leaves encrypted SQLite rows + `"merchant_payout_pins"` intact on disk; subsequent unlock recreates the runtime handle + Keystore bootstrap to re-hydrate LOCKED vaults requiring Spend PIN. `AppRuntime::drop` zeroizes RAM vaults and `SqlitePersistenceStore` subkeys (`ZeroizeOnDrop`) and closes the pool cleanly.

---

## 2. Tier-1 Android Keystore / StrongBox Bridge (`KeystoreVaultBridge.kt`, `SEC-M21-01`)

Create Tier-1 `apps/client_flutter/android/app/src/main/kotlin/org/kijiji/community/security/KeystoreVaultBridge.kt` and bind it in `MainActivity.configureFlutterEngine(...)` alongside `ScreenSecurityGuard.bindMethodChannel(...)` (`MainActivity.kt:14-20`).

| Property | Locked Specification (`SEC-M21-01`) |
|---|---|
| **MethodChannel & Concurrency** | `"org.kijiji.community/key_custody"` — **`@Synchronized`** lock guarding `getOrCreateStorageBootstrap()` against concurrent engine-init races |
| **Split-Brain & Alias-Overwrite Guard** | Fail closed (`PlatformException("KEYSTORE_UNAVAILABLE", ...)`) if **`!mskFile.exists() && (vaultDb.exists() || vaultWal.exists())`** OR if **`mskFile.exists()` and Keystore alias is absent**. **NEVER** call `KeyGenerator.generateKey()` when `mskFile.exists()` or `vaultDb.exists()`! |
| **Keystore Spec & StrongBox Fallback** | `"AndroidKeyStore"` alias `"org.kijiji.community.storage_wrap_key.v1"`; `AES/GCM/NoPadding`, `256-bit`, `PURPOSE_ENCRYPT \| PURPOSE_DECRYPT`, `setRandomizedEncryptionRequired(true)`, `setUserAuthenticationRequired(false)`. On API `>= 28` with `FEATURE_STRONGBOX_KEYSTORE`, request `setIsStrongBoxBacked(true)`, catching `StrongBoxUnavailableException` / `ProviderException` for transparent TEE Keystore fallback (`0` plaintext fallback) |
| **Correct GCM Encrypt / Decrypt** | **Encrypt:** call `cipher.init(Cipher.ENCRYPT_MODE, key)` with **NO caller-supplied IV**, read hardware-generated `val iv = cipher.iv` (assert `iv.size == 12`), call `cipher.updateAAD("org.kijiji.community:msk:v1".toByteArray(Charsets.UTF_8))`, then `doFinal(mskBytes)`. **Decrypt:** pass `GCMParameterSpec(128, iv)` strictly on `Cipher.DECRYPT_MODE`, call identical `cipher.updateAAD(...)`, then `doFinal(ciphertextAndTag)` |
| **Wrapped MSK File (`61` B) & Symlink/Fsync Hygiene** | Path: `<noBackupFilesDir.canonicalPath>/kijiji_msk.bin` (`[0x01 (1B) \| iv (12B) \| ct+tag (48B)]`). Verify neither `noBackupFilesDir` nor `kijiji_msk.bin` is a symlink (`Files.isSymbolicLink`), create temp file with POSIX **`0600` BEFORE writing bytes**, `fd.sync()` temp file, atomic rename to `kijiji_msk.bin`, and `fsync` parent directory (`FileChannel.open(dir, READ).force(true)`). Reinforced by `allowBackup="false"` & `fullBackupContent="false"` (`AndroidManifest.xml:9-10`) |
| **Zero-String Key Transfer** | Returns `Map { "dbPath", "storageRootDir", "masterStorageKeyBytes": ByteArray(32), "strongBoxBacked": Boolean }`. Kotlin zeroes temp `ByteArray` in `finally`; `0` `SharedPreferences`, `0` MSK log prints |

---

## 3. Durable `XChaCha20-Poly1305` `SqlitePersistenceStore` & HKDF Subkeys (`SEC-M21-04`, `SEC-M21-05`, `QA-M21-01`)

### 3.1 Pure-Rust HKDF-SHA256 & Strict Namespace Boundary (`crates/core-custody`)
Implement RFC 5869 HKDF-SHA256 over workspace `hmac 0.12` + `sha2 0.10` (`0` new crates, returning non-`Clone` `ZeroizeOnDrop` `StorageSubkeys`) with `STORAGE_HKDF_SALT = b"kijiji:client-storage:v1"`, deriving **4 strictly domain-separated 32-byte subkeys** (one dedicated subkey per allowlisted namespace):
- **`"vault_personal"`** -> `personal_vault_key` (`info = b"kijiji:storage:v1:vault_personal"`)
- **`"vault_shop"`** -> `shop_vault_key` (`info = b"kijiji:storage:v1:vault_shop"`)
- **`"app_state"`** -> `app_state_key` (`info = b"kijiji:storage:v1:app_state"`)
- **`"merchant_payout_pins"`** -> `merchant_payout_pins_key` (`info = b"kijiji:storage:v1:merchant_payout_pins"`)
- **Strict Allowlist & Vault Isolation (`SEC-M21-04`):** Reject any unknown/mis-cased namespace fail-closed (`KeystoreUnavailable`). Expose dedicated **`seal_vault(slot, Zeroizing<Vec<u8>>)` / `unseal_vault(slot) -> Result<Option<Zeroizing<Vec<u8>>>, DomainError>`** strictly on `SqlitePersistenceStore` (plaintext seeds/`nsec` NEVER cross unzeroized `LocalPersistencePort` or `VolatilePersistenceStore`!). `LocalPersistencePort::delete` and `wipe_namespace` **refuse** `"vault_personal"`, `"vault_shop"`, and `"merchant_payout_pins"` (`KeystoreUnavailable`).

### 3.2 Per-Row `XChaCha20-Poly1305`, Deterministic DI, Per-Connection PRAGMAs & Path Hygiene
- **AEAD (`chacha20poly1305::XChaCha20Poly1305`, 24-byte nonce):** Validate `namespace` & `key` as strictly printable ASCII (`0x21..=0x7E`, zero NUL/control chars, bounded lengths). Draw a fresh **24-byte nonce** via injected **`Arc<dyn EntropyPort>`**, timestamp via injected **`Arc<dyn ClockPort>`** (**zero `SystemTime::now()` / zero SQLite `unixepoch()` per `DAG-01`!**), and construct canonical length-prefixed AAD binding `envelope_version = 1`:
  `AAD = b"kijiji:kv:v1" || 1u8 || (ns.len() as u32).to_be_bytes() || ns || (key.len() as u32).to_be_bytes() || key`.
- **Per-Connection PRAGMAs & Schema (`migrations/client_sqlite/0001_init.sql`, embedded `include_str!`):**
  - Apply `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `secure_delete=ON`, `temp_store=MEMORY` on **every** connection open via `SqliteConnectOptions::pragma(...)` (inside a dedicated single-threaded Tokio runtime, `max_connections(1)`).
  - Table `encrypted_kv (namespace TEXT NOT NULL CHECK(length(namespace) BETWEEN 1 AND 64), key TEXT NOT NULL CHECK(length(key) BETWEEN 1 AND 128), envelope_version INTEGER NOT NULL CHECK(envelope_version = 1), nonce BLOB NOT NULL CHECK(length(nonce) = 24), ciphertext BLOB NOT NULL CHECK(length(ciphertext) >= 16), updated_at_unix INTEGER NOT NULL, PRIMARY KEY (namespace, key))` + `idx_encrypted_kv_ns (namespace)`.
  - Enforce POSIX **`0600`** permissions on `.db`, `-wal`, and `-shm` on Unix/Android.
- **Strict Path Hygiene (`SEC-M21-05`, `QA-M21-01`):** Validate `storage_root_dir` itself (must exist, be a directory, NOT a symlink, NOT under forbidden prefixes `/tmp`, `/var/tmp`, `/sdcard`, `/storage/emulated`, `/data/local/tmp`), require `db_path` to be a flat `.db` filename directly inside canonicalized `storage_root_dir` (Windows NTFS case-normalized prefix matching; zero `..`, `:memory:`, `file:`, or NUL/control chars), and verify `symlink_metadata` rejects symlinks on parent dir + `.db`, `-wal`, `-shm` if present. All M2.1 automated tests allocate isolated sandboxes strictly under gitignored **`<workspace>/target/m21-test-sandboxes/<unique-id>`** cleaned via RAII `Drop` / Flutter `addTearDown` (`NEG-M21-05` explicitly feeds `/tmp/...` & `/var/tmp/...` as negative inputs).

---

## 4. `main.dart` Factory, Default-ON `FLAG_SECURE` & Reproducible `.so` Bundling

```mermaid
flowchart LR
    Main["main.dart (buildRootAppForUri)"]
    Cond["runtime_bootstrap.dart (Conditional Import)"]
    Web["Web / flutter test -> FakeAppRuntimeFacade (0 dart:ffi, 0 dart:io)"]
    T1Chan["Tier-1 lib/core/security/native_security_channels.dart"]
    Android["Android KeystoreVaultBridge (@Synchronized AES/GCM StrongBox+TEE)"]
    FFI["RustFfiRuntimeFacade.openProduction(libapp_runtime.so)"]
    Cmd["dispatchUtf8Bytes -> pca_runtime_dispatch_json(configure_native_storage)"]
    DB["SqlitePersistenceStore (XChaCha20-Poly1305 + HKDF + ClockPort/EntropyPort)"]

    Main --> Cond
    Cond -->|"kIsWeb / Test"| Web
    Cond -->|"Android !kIsWeb"| T1Chan
    T1Chan <-->|"org.kijiji.community/key_custody (32B ByteArray)"| Android
    T1Chan -->|"Zeroized Uint8List MSK"| FFI
    FFI --> Cmd --> DB
```

1. **Conditional-Import Runtime Bootstrap (`runtime_bootstrap*.dart`):** `kIsWeb` uses `runtime_bootstrap_stub.dart` (`FakeAppRuntimeFacade(isWebSurface: true)`, `0` `dart:ffi`/`dart:io`). Native Android uses `runtime_bootstrap_native.dart` -> Tier-1 `KeystoreVaultChannel` -> `DynamicLibrary.open('libapp_runtime.so')` -> `RustFfiRuntimeFacade.openProduction(...)` -> `dispatchUtf8Bytes(configure_native_storage)` -> zeroize Dart buffers in `finally`. Fails closed to a blocking error screen on Android if `libapp_runtime.so` or Keystore fails (NEVER silently falling back to `FakeAppRuntimeFacade`). Preserves `buildRootAppForUri(..., {AppRuntimeFacade? facadeOverride})` so all `88/88` existing Flutter tests pass unchanged.
2. **Default-ON `ScreenSecurityController` (`SEC-M21-06`):** Tier-1 `ScreenSecurityChannel` (`org.kijiji.community/screen_security`) wrapped by Tier-2 `ScreenSecurityController(defaultSecure: true)`. `acquireSensitiveLock()` asserts `setFlagSecure(true)` on `SovereignBackupSheet`, Spend PIN, and `NIP-49` reveal; **`releaseSensitiveLock()` NEVER sends `setFlagSecure(false)` below app-wide default protection** (`MainActivity.onCreate` `FLAG_SECURE` remains unconditionally active).
3. **Deterministic Android `.so` Bundling (`.ci/reproducible-apk/build_reproducible_apk.sh`, `QA-M21-05`, `OPS-M21-01`):** Alongside existing NDK cross-compile (`arm64-v8a`, `armeabi-v7a`, zero `test-ffi-harness`, `17 prod / 0 test` ELF audit), lock deterministic C flags for bundled `libsqlite3-sys`:
   `CFLAGS_aarch64_linux_android` & `CFLAGS_armv7_linux_androideabi` = **`-ffile-prefix-map=/src=/pca-src -ffile-prefix-map=/opt/android-sdk=/pca-ndk -g0 -fvisibility=hidden -DSQLITE_DQS=0 -DSQLITE_SECURE_DELETE=1`** + **`export ZERO_AR_DATE=1`** *(deliberately omitting `-DSQLITE_OMIT_LOAD_EXTENSION=1` because `sqlx-sqlite-0.8.6` links `sqlite3_load_extension`, while SQLite disables dynamic extension loading by default at runtime)*. **Ops Note:** Rebuild the `.ci/reproducible-apk/Dockerfile` builder image before executing Stage-6 `just verify-reproducible-apk` (`GC5-09`, `<= 35 MB`/ABI).

---

## 5. Blast-Radius Tier Map & Verification Matrix (`NEG-M21-01`..`NEG-M21-08`)

### 5.1 File-Level Blast-Radius Tier Assignment (`BOUNDED_CONTEXTS_AND_TIER_MAP.md` §4)

| Tier | Exact Target Files (Slice M2.1) | Approval Gate |
|---|---|---|
| **Tier 1 (`HITL_REQUIRED`)** | • `crates/core-custody/src/lib.rs` (RFC 5869 HKDF-SHA256 4-subkey `StorageSubkeys` + `SeparatedKeyVault::from_persisted_record` cryptographic validation)<br>• `crates/core-redaction/src/lib.rs` & `infra/compose/otel-collector.yaml` (`master_storage_key`, `master_storage_key_hex`, `storage_wrap_key`, `msk=`)<br>• `crates/app-runtime/{Cargo.toml,src/lib.rs,src/security/mod.rs,src/security/sqlite_persistence.rs,tests/runtime_parity_tests.rs}` (`mod m21_native_storage_suite` hosting `NEG-M21-01`..`NEG-M21-06`) & `Cargo.lock` *(workspace edges only; `0` new external crates)*<br>• `migrations/client_sqlite/0001_init.sql`<br>• `apps/client_flutter/android/app/src/main/kotlin/org/kijiji/community/{MainActivity.kt,security/KeystoreVaultBridge.kt}`<br>• `apps/client_flutter/lib/core/security/native_security_channels.dart` *(consolidated Keystore + ScreenSecurity Tier-1 channels)*<br>• `apps/client_flutter/lib/main.dart`, `apps/client_flutter/test/**`<br>• `.ci/reproducible-apk/build_reproducible_apk.sh` | Explicit **Human HITL** + `security-auditor` + `qa-strategist` + `code-reviewer` + **Human** merge |
| **Tier 2** | • `apps/client_flutter/lib/application/{rust_ffi_runtime_facade.dart,runtime_bootstrap.dart,runtime_bootstrap_stub.dart,runtime_bootstrap_native.dart,screen_security_controller.dart}` | CI green + `qa-strategist` + `code-reviewer` + `security-auditor` + **Human** merge |
| **Tier 3** | • `apps/client_flutter/lib/presentation/screens/sovereign_backup_sheet.dart` (+ Spend PIN / NIP-49 reveal hooks via Tier-2 `ScreenSecurityController` — zero `dart:ffi` / `lib/core/security/**`) | CI green + 3× zero-flake + `qa-strategist` + `code-reviewer` |

### 5.2 Deterministic Verification Matrix (`NEG-M21-01`..`NEG-M21-08`)

| Test ID | Target Layer | Deterministic Assertion (`0` Network, `<workspace>/target/m21-test-sandboxes/<id>`, `3×` Zero-Flake) |
|---|---|---|
| **`NEG-M21-01`** | Rust `app-runtime` + `neg_suites` | **Crash-Restart, Overwrite Guard & Lock Parity:** Provision Personal + Shop vaults -> 3-word quiz + `ExportNostrBackupCard` -> persist profiles, communities, `merchant_payout_pins`, and 2 failed Spend PIN attempts -> verify re-calling `provision_native_account` / `provision_shop_account` fails closed (`KeystoreUnavailable`) -> drop `AppRuntime` -> reopen same `.db` + same MSK -> 100% hydrated, both vaults start **LOCKED** (`PinLockedCooldown` until valid PIN), `failed_pin_attempts` + `pin_locked_until` + `nostr_backup_confirmed` preserved; `LockAndWipeSession` zeroes RAM vaults while preserving encrypted DB + `merchant_payout_pins`. |
| **`NEG-M21-02`** | Rust `neg_suites` | **Zero Plaintext on Disk (Pre- & Post-Checkpoint) + Redaction:** Scan raw bytes of `.db`, `.db-wal`, and `.db-shm` BOTH before and after `PRAGMA wal_checkpoint(FULL)` for UTF-8 and raw hex bytes -> `0` BIP-39 words, `0` `nsec1`, `0` 64-hex secret keys, `0` Spend PINs, `0` plaintext `lud16`; verify Stage-1 `core-redaction` + Stage-2 `otel-collector.yaml` scrub `master_storage_key*`, `storage_wrap_key`, `msk=`, and `DomainError.safe_detail` echoes `0` paths/MSKs. |
| **`NEG-M21-03`** | Rust `neg_suites` | **XChaCha20 AAD, Version, Truncation & Subkey Tamper Rejection:** Copy ciphertext `vault_personal` -> `vault_shop`, swap two keys in `app_state`, set `envelope_version != 1`, truncate ciphertext `< 16 B`, flip 1 bit of nonce/ciphertext/tag, or pass unknown namespace -> every read/write fails closed (`KeystoreUnavailable`); `delete`/`wipe_namespace` on vaults & `merchant_payout_pins` rejected. |
| **`NEG-M21-04`** | Rust `neg_suites` | **Wrong-MSK & Corrupt-Vault Validation:** Reopen populated `.db` with wrong 32-byte MSK -> fails closed (`KeystoreUnavailable`) without modifying existing DB rows; tampered persisted vault JSON (bad BIP-39 checksum, mismatched `nostr_pubkey`, `shop_pubkey == personal_pubkey`, all-zero `pin_hash`) rejected fail-closed. |
| **`NEG-M21-05`** | Rust `neg_suites` | **Path Hygiene Guard:** Reject `..`, symlinked `storage_root_dir`/`.db`/`-wal`/`-shm`, `/tmp/...`, `/var/tmp/...`, `/sdcard/...`, `/storage/emulated/...`, `/data/local/tmp/...`, `:memory:`, `file:...`, nested subdirs, and paths outside `storage_root_dir` (`KeystoreUnavailable`). |
| **`NEG-M21-06`** | Rust `neg_suites` | **Web & One-Shot Guard:** `is_web_surface = true` rejects `ConfigureNativeStorage` (`KeystoreUnavailable`, `0` disk files); second `ConfigureNativeStorage` on native fails closed (`KeystoreUnavailable`). |
| **`NEG-M21-07`** | Flutter Host FFI + CI | **Dual-Constructor Host-Dylib Parity & 17-Export Lock:** `rust_ffi_parity_test.dart` runs full persistence round-trip over BOTH **`pca_runtime_new(0)`** AND **`pca_runtime_new_with_virtual_clock(0, 1700000000)`** (proving zero-sleep deterministic `failed_pin_attempts` + `pin_locked_until` across restart + `dispatchUtf8Bytes` zeroization on `Ok` & `Err`); `just check-prod-ffi-exports` asserts exact **`17 prod / 0 test / 0 undeclared`**; `Cargo.lock` & `pubspec.lock` show **`0` new external deps**. |
| **`NEG-M21-08`** | Kotlin Static + Flutter + APK | **Keystore, Default-ON `FLAG_SECURE` & Repro APK Gate:** Static audit confirms `KeystoreVaultBridge.kt` has `@Synchronized`, split-brain/alias guard, hardware-generated IV on `ENCRYPT_MODE`, `updateAAD` both directions, symlink check + `0600` temp + file/dir `fsync`, `noBackupFilesDir`, `0` `SharedPreferences`, `0` MSK logs; widget tests prove `ScreenSecurityController(defaultSecure: true)` asserts `setFlagSecure(true)` on `SovereignBackupSheet`/PIN/`NIP-49` and `releaseSensitiveLock()` **never** sends `setFlagSecure(false)`; `just verify-r3-gate` passes `3×` (`88/88+` Flutter tests); Stage-6 `just verify-reproducible-apk` (post-Dockerfile rebuild) confirms bit-for-bit identical FOSS APKs (`<= 35 MB`/ABI). |
