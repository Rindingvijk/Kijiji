# Hermetic `--network=none` Reproducible Release & Offline Hardware Signing Runbook (`Project_Communty_App`)

- **Document Status:** `Phase 5 Slice 5.4d Operational Runbook & Live Reproducibility Evidence — Unanimous 4/4 Independent Gate PASS (Air-Gapped RC Hardware Signing Ceremony Pending Q5)`
- **Owner Role:** `deploy-ops` *(Exclusive Write Path: `docs/ops/**`; `author != verifier` enforced)*
- **Date (UTC):** `2026-12-28` *(updated for Fase C `ADR-0003` §4.1 #2 Rev-2 & `ADR-0006` §18.4: `protobuf-compiler` in hermetic builder, `SEC-P5S4D-05` closure, `PCA_SPARK_BUILD_MODE` matrix, and keyless `GC5-09` FOSS vs. official Mainnet `--dart-define` lane)*
- **Human Operator Approved Tier-1 HITL Scope (`2026-12-15` & `2026-12-27`, Ramon Korpel):**
  - Canonical Android `applicationId`: **`org.kijiji.community`** (`foss` sovereign flavor; official neutral Kijiji brand domain **`getkijiji.com`**; supersedes the pre-`ADR-0006` Slice 5.4d package ID).
  - Live unsigned `--network=none` dual-container reproducible APK verification executed in Slice 5.4d (`GC5-09`); air-gapped / hardware-backed release signing ceremony (`Q5`) executed by the Human maintainer strictly at Release Candidate cut.
- **Accepted ADRs & Security Invariants Honored (`0` deviations):**
  - [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md) *(Flutter + Shared Rust Core, `foss` vs. `play` flavors, `<= 35 MB` split-ABI budget, Hardware Keystore / `FLAG_SECURE`, Web SRI + strict CSP)*
  - [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) *(§4 #4 & §7 #1 Hermetic `--network=none` Reproducible FOSS APKs, Offline/Hardware Key Separation, Multi-Channel Sovereign Distribution)*
  - [`docs/ops/PHASE_5_EXECUTION_PLAN.md`](PHASE_5_EXECUTION_PLAN.md) *(§5.3 `GC5-09` & §5.4 `GC5-10`)*
  - [`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](DEPLOYMENT_AND_ROLLBACK_BASELINE.md) *(Pillars `R3.5`, `R3.6`)*
  - [`docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md`](STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md) *(Track 4 Pre-Flight & OCI `@sha256:` Digest Pinning)*
  - [`docs/ops/PHASE_5_STAGING_SOAK_AND_ROLLBACK_EVIDENCE.md`](PHASE_5_STAGING_SOAK_AND_ROLLBACK_EVIDENCE.md) *(Slice 5.4a–5.4b Live Stage 6 & Rollback Evidence)*
  - Security Controls Closed: **`SEC-EXP-04`**, **`SEC-P3-04`**, **`CR-P3-04`**, **`CR-P3-07`**, **`QA-FT2-06`**, **`SEC-P4S3-01`**, **`SEC-P5S4D-05`**, **`SEC-FC-07`**.

---

## 1. Architecture & Zero-CI-Key Invariant (`SEC-P3-04`, `SEC-EXP-04`, `CR-P3-04`)

> [!CAUTION]
> **Non-Negotiable Zero-CI-Key Invariant (`SEC-P3-04`, `10-security-invariants.md` #1):**
> CI runners, Git repositories, and `.ci/reproducible-apk/**` builder images MUST hold **`0` release signing keys**:
> - **`0` Android release keystores** (`.jks`, `.keystore`, `.p12`, `.pk8`) or keystore passphrases in Git or CI env vars.
> - **`0` OpenPGP, `minisign`, Nostr (`nsec`), or `Cosign` private signing keys** in Git, Docker layers, or CI `secrets.*`.
> - CI produces strictly **unsigned**, bit-for-bit reproducible FOSS APKs; the Human maintainer signs verified release binaries and checksums strictly on an **air-gapped / hardware-backed signing workstation** (§3).

### 1.1 Hermetic Builder Toolchain Pins (`.ci/reproducible-apk/Dockerfile`)

The Tier-1 hermetic container builder (`.ci/reproducible-apk/Dockerfile`, targeting a **`linux/amd64`** builder host) pre-bakes and **`SHA-256`**-verifies every build input (`SHA-256` for Flutter `3.50.2`, Android `cmdline-tools;24.0`, and Gradle `9.5.0` — zero `sha1sum`, closing `SEC-P5S4D-05`) and installs Debian Bookworm `protobuf-compiler` (`protoc`) + `libprotobuf-dev` (well-known `google/protobuf/*.proto` headers required by `spark-sdk`) so the actual APK compilation stage executes with **`--network=none`** (zero network access, zero unpinned downloads, zero dynamic cache drift) while keeping local developer `just verify-r3-gate` **`0`-`protoc`** and **`100% --offline`**:

| Component | Locked Version & Integrity Pin | Determinism & Sovereignty Guard |
|---|---|---|
| **Base Rust / Linux Image** | `rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc` | Immutable top-level `@sha256:` pin (`linux/amd64` builder host) resolved via `docker buildx imagetools inspect` (never floating `:latest` or bare tag). |
| **Protobuf Compiler (`protoc` + headers)** | Debian Bookworm `protobuf-compiler` + `libprotobuf-dev` (`--no-install-recommends`) | Enables offline `--network=none` compilation of `breez-sdk-spark` protobuf schemas (including well-known `google/protobuf/{timestamp,empty,descriptor,duration}.proto`) inside the hermetic builder without requiring `protoc` on local developer workstations (`just verify-r3-gate` remains `0`-`protoc`). |
| **Rust Cross-Targets** | `aarch64-linux-android` + `armv7-linux-androideabi` | Compiles `crates/app-runtime` (`cdylib` `libapp_runtime.so`, `opt-level = "z"`, `lto = true`, `strip = true`, `--locked --offline`, `--remap-path-prefix` stripping build paths) with fail-closed `PCA_SPARK_BUILD_MODE` (`offline` default `--features live-network`). |
| **Flutter SDK** | **`3.50.2`** *(exact upstream tarball `SHA-256` verified via `sha256sum -c`)* | Matches `.github/workflows/ci.yml` Job 3 pin (`flutter-version: "3.50.2"`), pre-baked `PUB_CACHE`, `flutter build apk --release --flavor foss --split-per-abi --no-pub`. |
| **Android SDK / NDK** | **`cmdline-tools;24.0`** (`SHA-256` `c71a5ad028f8cd0ed744b0876beb0007f93d082a7ba3e215685bb2b6420da9d3` verified strictly via `sha256sum -c`, zero `sha1sum`), **Android SDK Platform `36`**, **NDK `28.2.13676358`** | Explicit `minSdk = maxOf(flutter.minSdkVersion, 24)` (`SEC-P5S4D-05`), `targetSdk = 36`; zero Play Services / Firebase SDK packages installed. |
| **Gradle Wrapper** | **`9.5.0`** *(exact distribution `SHA-256` verified via `distributionSha256Sum`)* | Offline Gradle cache pre-populated in builder image; `--offline --no-daemon` during `--network=none` build runs. |
| **Determinism & ZIP Hygiene** | `SOURCE_DATE_EPOCH` pinned strictly to Git commit timestamp (`git log -1 --format=%ct`) | Normalized ZIP entry timestamps, deterministic file sorting, fixed permissions, `preserveFileTimestamps = false`, `reproducibleFileOrder = true`, `TZ=UTC`, `LC_ALL=C.UTF-8`. |
| **Google Dependency Metadata Block** | **`dependenciesInfo { includeInApk = false; includeInBundle = false }`** | Strips the Google-proprietary encrypted dependency metadata signing block from the APK so F-Droid & third-party clean-room verifiers achieve exact bit-for-bit reproducibility. |

### 1.1.1 `PCA_SPARK_BUILD_MODE` Matrix, Keyless `GC5-09` FOSS Lane vs. Official Mainnet Lane (`CR-P3-07`, `SEC-FC-07`)

`.ci/reproducible-apk/build_reproducible_apk.sh` enforces a strict fail-closed build-mode selector and Founder-approved **Option B tiered per-ABI APK size budget** (`ADR-0002` §7 #6, keeping `useLegacyPackaging = false` for Android 15+ 16 KiB `.so` page alignment) on BOTH `arm64-v8a` and `armeabi-v7a`: **`<= 35 MiB`** (`36,700,160` bytes) for `offline` builds and **`<= 50 MiB`** (`52,428,800` bytes) for Spark-enabled `regtest`/`mainnet` builds (`breez-sdk-spark 0.29.0` uncompressed `.so` libs):

| `PCA_SPARK_BUILD_MODE` | Rust `app-runtime` Features | Per-ABI Size Ceiling (`useLegacyPackaging = false`) | Required Confirmation Gate | `PCA_BREEZ_API_KEY` Policy (`CR-P3-07`) | Intended Use |
|---|---|---|---|---|---|
| **`offline`** *(default)* | `--features live-network` (`0` Spark crates) | **`<= 35 MiB`** (`36,700,160 B`) | None | **MUST be unset/empty** (fails closed if set) | Baseline `GC5-09` hermetic reproducible FOSS verification & Slice 5.4d parity |
| **`regtest`** | `--features live-spark-sdk` (`LiveSparkNetwork::Regtest`, `0` real Mainnet sats) | **`<= 50 MiB`** (`52,428,800 B`) | None | Optional runtime env injected silently via `--dart-define` ONLY when `PCA_REPRODUCIBLE_FOSS_MODE=0`; **MUST be empty** when `PCA_REPRODUCIBLE_FOSS_MODE=1` | `GC5-05` Regtest 12-word recovery & Lightning/Zap sideload drills |
| **`mainnet`** | `--features live-spark-mainnet` (`LiveSparkNetwork::Mainnet`) | **`<= 50 MiB`** (`52,428,800 B`) | **Fails closed unless `PCA_CONFIRM_GC5_10_MAINNET_BUILD=YES`** | Optional runtime env injected silently via `--dart-define` ONLY when `PCA_REPRODUCIBLE_FOSS_MODE=0`; **MUST be empty** in keyless `GC5-09` / F-Droid rebuilds | Post-`GC5-10` Human-approved official Mainnet RC release |
| *Any other value* | *(none — aborts immediately)* | N/A | Fails closed (`exit 1`, zero raw env echo) | Forbidden | Fail-closed misconfiguration protection |

> [!IMPORTANT]
> **Keyless Reproducible FOSS (`GC5-09`) vs. Official `--dart-define` Mainnet Lane (`CR-P3-07`):**
> - **Keyless Reproducible FOSS Lane (`PCA_REPRODUCIBLE_FOSS_MODE=1`, `scripts/verify_reproducible_apk.mjs`):** Fails closed if `PCA_BREEZ_API_KEY` is non-empty, guaranteeing **bit-for-bit reproducibility** by F-Droid and any independent rebuilder without needing a Breez API key. Users may supply or override their own Breez API key at runtime under **Settings -> Advanced Wallet** (RAM-only `Zeroizing<String>`, never persisted to SQLite/logs) or connect a sovereign `NIP-47` NWC wallet (`NIP-44`-only).
> - **Official Signed Mainnet Release Lane (Optional `--dart-define`):** When the maintainer passes a runtime `PCA_BREEZ_API_KEY` during an explicit `PCA_SPARK_BUILD_MODE=mainnet` + `PCA_CONFIRM_GC5_10_MAINNET_BUILD=YES` build (`PCA_REPRODUCIBLE_FOSS_MODE=0`), `build_reproducible_apk.sh` forwards `--dart-define=PCA_BREEZ_API_KEY=...` silently to `flutter build apk` (NEVER committed to Git, NEVER baked into `Dockerfile` `ARG`/`ENV` or Docker layers, NEVER echoed to stdout/stderr/logs). Be transparent in release notes that `--dart-define` embeds this non-custodial client rate-limit token into compiled AOT `libapp.so` and remains runtime-overridable in Settings.
> - **Option B Tiered Per-ABI Size Budget (`<= 35 MiB` offline / `<= 50 MiB` Spark):** Both `build_reproducible_apk.sh` and `scripts/verify_reproducible_apk.mjs` preserve `useLegacyPackaging = false` (16 KiB `.so` page alignment) and fail closed if either `foss-arm64-v8a-unsigned.apk` or `foss-armeabi-v7a-unsigned.apk` exceeds `36,700,160` bytes (`35 MiB`) in `offline` mode or `52,428,800` bytes (`50 MiB`) in Spark-enabled `regtest`/`mainnet` mode (`breez-sdk-spark 0.29.0`).

### 1.2 Sovereign `foss` Android Flavor Security Contract (`ADR-0002` §4)

Every `foss` release APK built under `apps/client_flutter/android/` MUST enforce all six invariants below:
1. **Canonical Application ID:** `org.kijiji.community` (neutral Kijiji platform package ID on `getkijiji.com`; distinct from any debug/test suffix).
2. **Zero Proprietary Google Blobs (`SEC-EXP-04`):** Strictly `0` `com.google.android.gms.*`, `com.google.firebase.*`, `com.google.mlkit.*`, or Play Core classes; uses FOSS ZXing QR scanning and FOSS UnifiedPush (with `100%` app functionality when push is disabled).
3. **Key Custody & Anti-Extraction Manifest Hardening:** `android:allowBackup="false"`, `android:fullBackupContent="false"`, `android:usesCleartextTraffic="false"`, hardware-backed Android Keystore / StrongBox (`flutter_secure_storage`), and **`WindowManager.LayoutParams.FLAG_SECURE`** enforced on seed backup, recovery, and Spend PIN screens.
4. **Unsigned Output Strictly Enforced in Builder:** `signingConfig = null` on the hermetic `foss` unsigned release build so the container emits `foss-arm64-v8a-unsigned.apk` and `foss-armeabi-v7a-unsigned.apk` with **`0` signature blocks**.
5. **Production FFI Export Hygiene (`QA-FT2-06`, `SEC-P4S3-01`):** Embedded `lib/arm64-v8a/libapp_runtime.so` and `lib/armeabi-v7a/libapp_runtime.so` MUST export strictly **`17` production** symbols and **`0` test-only (`test_ffi_*`)** symbols.
6. **Emerging-Market Tiered Per-ABI Size Budget (`ADR-0002` §7 #6, Founder-Approved Option B):** Each split-ABI APK (`arm64-v8a` and `armeabi-v7a`, with `useLegacyPackaging = false` for 16 KiB `.so` alignment) MUST stay **`<= 35 MiB`** (`36,700,160` bytes) in `offline` mode and **`<= 50 MiB`** (`52,428,800` bytes) in Spark-enabled `regtest`/`mainnet` mode (`breez-sdk-spark 0.29.0`).

---

## 2. Clean-Room `--network=none` Dual-Container Reproducibility Procedure (`just verify-reproducible-apk`)

To prove that two independent builds on different machines, directories, hostnames, and wall clocks yield **bit-for-bit identical** unsigned FOSS APKs (`GC5-09`), execute the clean-room dual-container verification gate.

### 2.1 Prerequisites
- Clean committed Git working tree (`git status --short` empty) passing Track 4 pre-flight (`just verify-r3-gate` and `just verify-web-build-sri`).
- Docker Engine (`>= 24.0`, verified on Docker Desktop Engine `28.3.0`) on a **`linux/amd64`** builder host (or `linux/amd64` Docker runtime) with at least `6 GB` RAM allocated to Docker and `>= 15 GB` free disk space.
- Zero signing keys present in the repository or host environment (`node scripts/check_governance_ci.mjs` exits `0`).

### 2.2 Single-Command Verification (`just verify-reproducible-apk`)

```powershell
# Run from repository root (Windows PowerShell 5.1, macOS, or Linux on linux/amd64 Docker runtime)
just verify-reproducible-apk
```

`scripts/verify_reproducible_apk.mjs` automates the sequential `--network=none` dual-container runs (`--cap-drop=ALL --security-opt no-new-privileges:true`), compares `SHA-256(build_A) == SHA-256(build_B)` for both split-ABI APKs, enforces the Option B tiered per-ABI budget (`<= 35 MiB` `offline` / `<= 50 MiB` Spark `regtest`/`mainnet`) and `0` v1/v2/v3/v4 signing blocks, scans decompressed `classes*.dex` bytecode for zero GMS/Firebase/MLKit/Play Core descriptors, and extracts/audits embedded `lib/<abi>/libapp_runtime.so` ELF64/ELF32 dynamic export tables (`17` prod / `0` test-harness exports) directly on the host.

### 2.3 Exact Manual Two-Container Verification Steps (Equivalent Under the Hood)

1. **Build the Pinned Hermetic Builder Image (Network Allowed Strictly for Pinned Checksum-Verified Toolchain Fetch):**
   ```bash
   # Inspect the pinned base Rust digest if rotating toolchain versions:
   docker buildx imagetools inspect rust:1.100.1-slim-bookworm

   # Build hermetic offline-capable builder image (`linux/amd64`; .ci/reproducible-apk/Dockerfile
   # hard-pins `FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b...`, `protobuf-compiler` +
   # `libprotobuf-dev`, Flutter 3.50.2 SHA-256, Android cmdline-tools;24.0 SHA-256, SDK 36,
   # NDK 28.2.13676358, Gradle 9.5.0 SHA-256; 0 signing keys, 0 Breez API keys!)
   docker build -f .ci/reproducible-apk/Dockerfile \
     -t pca-reproducible-apk-builder:local .
   ```
2. **Execute Two Sequential Clean-Room `--network=none` Runs (`build_A` vs. `build_B`):**
   Use **distinct container hostnames**, **distinct workspace mount paths**, and **distinct wall clocks** (separated by a sleep) while locking `SOURCE_DATE_EPOCH` to the Git commit timestamp and capping container resources at `--memory=4g --memory-swap=6g --cpus=2`:
   ```bash
   COMMIT_SHA="$(git rev-parse HEAD)"
   SOURCE_DATE_EPOCH="$(git log -1 --format=%ct "${COMMIT_SHA}")"
   mkdir -p out/repro/build_A out/repro/build_B

   # Clean-room Run A (`--network=none`, hostname `repro-build-a`, source mount `/src-run-a`)
   docker run --rm --network=none \
     --hostname repro-build-a \
     --memory=4g --memory-swap=6g --cpus=2 \
     --cap-drop=ALL --security-opt no-new-privileges:true \
     -e "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
     -e "PCA_SRC_DIR=/src-run-a" \
     -e "PCA_OUT_DIR=/out" \
     -v "$(pwd):/src-run-a:ro" \
     -v "$(pwd)/out/repro/build_A:/out" \
     pca-reproducible-apk-builder:local

   # Advance wall clock deliberately so any unpinned timestamp leaks fail the diff!
   sleep 5

   # Clean-room Run B (`--network=none`, hostname `repro-build-b`, source mount `/src-run-b`)
   docker run --rm --network=none \
     --hostname repro-build-b \
     --memory=4g --memory-swap=6g --cpus=2 \
     --cap-drop=ALL --security-opt no-new-privileges:true \
     -e "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
     -e "PCA_SRC_DIR=/src-run-b" \
     -e "PCA_OUT_DIR=/out" \
     -v "$(pwd):/src-run-b:ro" \
     -v "$(pwd)/out/repro/build_B:/out" \
     pca-reproducible-apk-builder:local
   ```
   *(On Windows PowerShell 5.1, replace `$(pwd)` with `${PWD}`.)*

3. **Mandatory Blocking Assertions (All 5 Must Pass):**
   ```bash
   # 1. Bit-for-bit SHA-256 identity across build_A and build_B for BOTH ABIs
   for abi in arm64-v8a armeabi-v7a; do
     apk="foss-${abi}-unsigned.apk"
     sha_a="$(sha256sum "out/repro/build_A/${apk}" | awk '{print $1}')"
     sha_b="$(sha256sum "out/repro/build_B/${apk}" | awk '{print $1}')"
     echo "${abi}: build_A=${sha_a}  build_B=${sha_b}"
     test "${sha_a}" = "${sha_b}"

     # 2. Option B tiered per-ABI size budget: <= 35 MiB (36,700,160 B) offline; <= 50 MiB (52,428,800 B) Spark regtest/mainnet
     max_bytes=36700160
     if [ "${PCA_SPARK_BUILD_MODE:-offline}" != "offline" ]; then max_bytes=52428800; fi
     bytes="$(wc -c < "out/repro/build_A/${apk}")"
     echo "${abi}: size=${bytes} bytes (budget <= ${max_bytes})"
     test "${bytes}" -le "${max_bytes}"
   done

   # 3. Extract & inspect embedded lib/<abi>/libapp_runtime.so ELF64/ELF32 dynamic symbol tables
   #    (strictly 17 prod / 0 test-harness exports) directly on the host via `scripts/verify_reproducible_apk.mjs`
   #    + `scripts/check_prod_ffi_exports.mjs`.

   # 4. Scan decompressed `classes*.dex` bytecode on the host for 0 GMS / Firebase / MLKit / Play Core
   #    descriptors, 0 dependenciesInfo block, and 0 signature blocks
   #    (no `META-INF/*.RSA`, `*.DSA`, `*.EC`, `*.SF`, and no APK Signing Block v2/v3).
   ```

---

## 3. Air-Gapped / Hardware-Backed Release Signing Ceremony (`Q5` — Release Candidate Cut)

> [!IMPORTANT]
> **Strict Key-Custody Separation (`SEC-P3-04`):** Execute this ceremony **ONLY** at Release Candidate / Production release cut on a dedicated **air-gapped or hardware-token signing workstation** (e.g., YubiKey 5 / Nitrokey OpenPGP card + offline LUKS-encrypted Android keystore volume). **NEVER** upload any signing keystore, OpenPGP private key, `minisign` secret key, or Release `nsec` to GitHub Actions, Forgejo, VPS hosts, or agent workspaces.

### 3.1 Pre-Ceremony Verification Gate (On Air-Gapped Signing Workstation)

1. Transfer the unsigned reproducible FOSS APKs (`foss-arm64-v8a-unsigned.apk`, `foss-armeabi-v7a-unsigned.apk`), offline Web Companion SRI bundle, Desktop binaries, and pinned `@sha256:` OCI server digests onto the signing workstation via verified read-only media.
2. **Independent Hash Cross-Check:** Recompute `sha256sum` on both unsigned APKs and verify they match **100% byte-for-byte** against:
   - the clean-room `build_A` == `build_B` digests recorded from `just verify-reproducible-apk`, AND
   - the independent CI / second-maintainer build transcript (abort ceremony immediately on any 1-bit mismatch!).
3. Confirm **`apksigner`**, **`gpg`** (backed by hardware smartcard/YubiKey), **`minisign`**, and **`cosign`** (optional, for OCI server images) are available on the signing workstation.

### 3.2 Step 1 — Sign Split-ABI FOSS APKs (APK Signature Scheme **v2 + v3 ONLY** — Immune to Janus v1)

Because `minSdk = 24` (Android 7.0+), **APK Signature Scheme v1 (JAR signing) MUST remain explicitly disabled (`--v1-signing-enabled false`)** to eliminate Janus (CVE-2017-13156) ZIP-prepend tampering:

```bash
RELEASE_TAG="v0.1.0"   # Replace with exact SemVer release tag
KEYSTORE_PATH="/mnt/offline-vault/pca-android-release.jks"
KEY_ALIAS="pca-foss-release"
KS_PASS_FILE="/mnt/offline-vault/ks.pass"   # chmod 400 offline file — NEVER pass raw passphrase on CLI argv!

# Verify 16 KiB `.so` page alignment & sign BOTH ABIs with v2 + v3 ONLY (`--v1-signing-enabled false`)
for abi in arm64-v8a armeabi-v7a; do
  unsigned="foss-${abi}-unsigned.apk"
  signed="org.kijiji.community-${RELEASE_TAG}-foss-${abi}.apk"

  # Unsigned APKs emitted by `.ci/reproducible-apk/build_reproducible_apk.sh` are already
  # 16 KiB `.so` page-aligned (`zipalign -P 16 -f 4`). Verify directly before signing;
  # NEVER run `zipalign -p 4` (which downgrades 16 KiB page alignment to 4 KiB)!
  # If ever re-aligning an unaligned APK, use strictly:
  #   aligned="org.kijiji.community-${RELEASE_TAG}-foss-${abi}-aligned.apk"
  #   zipalign -P 16 -f -v 4 "${unsigned}" "${aligned}" && zipalign -c -P 16 4 "${aligned}"
  zipalign -c -P 16 4 "${unsigned}"

  apksigner sign \
    --ks "${KEYSTORE_PATH}" \
    --ks-key-alias "${KEY_ALIAS}" \
    --ks-pass "file:${KS_PASS_FILE}" \
    --v1-signing-enabled false \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --min-sdk-version 24 \
    --out "${signed}" \
    "${unsigned}"

  # Blocking post-sign cryptographic & 16 KiB page-alignment verification
  # (assert v2=true, v3=true, v1=false, exact pinned cert SHA-256 & 16 KiB `.so` alignment!)
  apksigner verify --verbose --print-certs --min-sdk-version 24 "${signed}"
  zipalign -c -P 16 4 "${signed}"
done
```

Record the printed **`Signer #1 certificate SHA-256 digest`** and confirm it matches the pinned Project Release APK signing certificate fingerprint published in documentation, Obtainium, Zapstore, and F-Droid metadata.

### 3.3 Step 2 — Assemble Unified Deterministic `SHA256SUMS.txt`

Combine every release artifact into one sorted canonical manifest covering signed APKs, unsigned reproducible APKs (so any community member can reproduce and compare without the signing key), offline Web SRI bundle, Desktop binaries, and pinned `@sha256:` OCI server digests:

```bash
{
  # 1. Signed FOSS Android APKs (v2+v3)
  sha256sum "org.kijiji.community-${RELEASE_TAG}-foss-arm64-v8a.apk"
  sha256sum "org.kijiji.community-${RELEASE_TAG}-foss-armeabi-v7a.apk"

  # 2. Unsigned Reproducible FOSS APKs (third-party --network=none diff reference)
  sha256sum "foss-arm64-v8a-unsigned.apk"
  sha256sum "foss-armeabi-v7a-unsigned.apk"

  # 3. Offline Web Companion SRI Bundle (output of `just verify-web-build-sri`)
  sha256sum "pca-web-companion-${RELEASE_TAG}-sri.tar.gz"

  # 4. Desktop Binaries (include every built platform artifact)
  # sha256sum "pca-desktop-${RELEASE_TAG}-linux-x86_64.AppImage"
  # sha256sum "pca-desktop-${RELEASE_TAG}-macos-universal.dmg"
  # sha256sum "pca-desktop-${RELEASE_TAG}-windows-x64.msix"

  # 5. Pinned Multi-Arch OCI Server Image Manifest Digests (`docker buildx imagetools inspect`)
  printf '%s  %s\n' "<RELAY_OCI_64_HEX_DIGEST>" "oci:pca-relay-server:${RELEASE_TAG}"
  printf '%s  %s\n' "<PDF_WORKER_OCI_64_HEX_DIGEST>" "oci:pca-pdf-sanitizer-worker:${RELEASE_TAG}"
} | LC_ALL=C sort -k2 > SHA256SUMS.txt

cat SHA256SUMS.txt
```

### 3.4 Step 3 — Dual Detach-Sign `SHA256SUMS.txt` (OpenPGP `.asc` + `minisign` `.minisig`)

Dual-signing guarantees verification across both traditional Linux/Bitcoin OpenPGP tooling (`gpg`) and minimal lightweight emerging-market/mobile verification tooling (`minisign`):

```bash
# 1. OpenPGP ASCII-armored detached signature (hardware YubiKey / offline GPG key)
gpg --armor --detach-sign \
  --local-user "<PROJECT_RELEASE_PGP_FINGERPRINT>" \
  --output SHA256SUMS.txt.asc \
  SHA256SUMS.txt

gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt

# 2. minisign detached signature (offline minisign key; prompts interactively for key password)
minisign -Sm SHA256SUMS.txt \
  -s "/mnt/offline-vault/pca-release.minisign.key" \
  -x SHA256SUMS.txt.minisig \
  -t "Project_Communty_App ${RELEASE_TAG} verified release"

minisign -Vm SHA256SUMS.txt \
  -P "<PROJECT_RELEASE_MINISIGN_PUBKEY>" \
  -x SHA256SUMS.txt.minisig
```

### 3.5 Step 4 — Nostr-Signed Release Announcement (`kind:30063`) & Optional OCI `Cosign`

1. **Nostr Release Event (`kind:30063`, Zapstore & Sovereign Relay Compatible):**
   On the offline/hardware signer holding the pinned **Project Release `npub`** (never an individual community `owner_pubkey` and never stored in CI), sign a Nostr `kind:30063` release event containing:
   - `["d", "org.kijiji.community"]`
   - `["version", "<RELEASE_TAG>"]`
   - `["i", "org.kijiji.community"]`
   - `["x", "<ARM64_SIGNED_APK_SHA256>"]` and `["x", "<ARMV7_SIGNED_APK_SHA256>"]`
   - `["c", "<PINNED_APK_SIGNING_CERT_SHA256>"]`
   - `["r", "<DIRECT_RELEASE_HTTPS_URL>"]` and `["r", "<COMMUNITY_RELAY_MIRROR_URL>"]`
   - Content: concise changelog + `SHA256SUMS.txt` SHA-256 digest (`0` PII, `0` secrets).
   Broadcast the signed JSON event from a networked relay workstation after transferring the signed event JSON out of the air-gap.
2. **Optional OCI Server Image `Cosign` Signature:**
   When publishing `pca-relay-server` and `pca-pdf-sanitizer-worker` to a public OCI registry, sign the immutable `@sha256:` manifest digests directly using a hardware-backed / offline `cosign` key (zero CI secrets):
   ```bash
   cosign sign --key "<HARDWARE_OR_OFFLINE_COSIGN_KEY>" \
     "<REGISTRY>/pca-relay-server@sha256:<RELAY_OCI_64_HEX_DIGEST>"
   cosign sign --key "<HARDWARE_OR_OFFLINE_COSIGN_KEY>" \
     "<REGISTRY>/pca-pdf-sanitizer-worker@sha256:<PDF_WORKER_OCI_64_HEX_DIGEST>"

   cosign verify --key "<PROJECT_RELEASE_COSIGN_PUBKEY>" \
     "<REGISTRY>/pca-relay-server@sha256:<RELAY_OCI_64_HEX_DIGEST>"
   ```

---

## 4. Multi-Channel Sovereign Distribution, End-User Verification & Key Revocation

### 4.1 Sovereign Distribution Matrix (`ADR-0002`, `ADR-0005` §4 #4)

| Channel | Artifact / Flavor | Trust Anchor & Verification Mechanism | Operational Publish Steps |
|---|---|---|---|
| **Direct Releases** *(GitHub / Forgejo Releases)* | Signed `foss` split-ABI APKs (`arm64-v8a`, `armeabi-v7a`) + unsigned APKs + `SHA256SUMS.txt` + `.asc` + `.minisig` + Web SRI tarball + Desktop binaries | OpenPGP fingerprint + `minisign` pubkey + APK v2/v3 cert SHA-256 | Upload signed artifacts strictly **after** local verification of `.asc`, `.minisig`, `sha256sum -c`, and `apksigner verify`. Never attach CI-built unsigned APKs as user-facing installers without clear `-unsigned` naming. |
| **Community Relay Mirror** | Signed `foss` APKs + `SHA256SUMS.txt` + `.asc` + `.minisig` | Same pinned OpenPGP / `minisign` / APK cert SHA-256 + signed `kind:30063` event | Mirror verified release artifacts onto community-hosted Class A Blossom or static HTTPS `/releases/` origin so local African/Kenyan/Burundian/Pakistani communities can install over low-bandwidth local links without GitHub dependency. |
| **Obtainium** | Tracks Direct Releases (`foss` split-ABI APKs) | Pinned APK signing certificate SHA-256 + matching `org.kijiji.community` | Publish canonical Obtainium JSON config pinning `org.kijiji.community` and matching regex `org\.kijiji\.community-.*-foss-(arm64-v8a\|armeabi-v7a)\.apk$` (never matching `-unsigned.apk`). |
| **Zapstore** | Signed `foss` APKs via Nostr `kind:30063` release event | Pinned Project Release `npub` + APK v2/v3 signing certificate SHA-256 | Publish signed `kind:30063` event (§3.5) to Zapstore relays & community relays; verify Zapstore client displays verified Release `npub` and exact SHA-256 hash. |
| **F-Droid** | `foss` flavor (`dependenciesInfo = false`, `0` GMS/FCM) | F-Droid clean-room reproducible build verifier (`Binaries:` matching upstream signed APK) | Submit/update F-Droid metadata referencing exact release tag commit, `foss` flavor, and upstream signed APK URL so F-Droid verifies bit-for-bit reproducibility against our signed binary. |
| **Google Play Store** *(Future `play` Convenience Channel)* | `play` flavor (identical Rust Core + optional blind FCM receiver behind `PushNotificationPort`) | Play App Signing / distinct `play` release track | Never replace `foss` APKs with `play` builds on sovereign channels; keep `foss` 100% GMS-free forever. |
| **Apple App Store / Desktop / Static Web SRI** | iOS IPA, Desktop (`AppImage`/`Flatpak`/`DMG`/`MSIX`), static Web Companion (`build/web`) | Apple Developer / notarization; OpenPGP + `minisign` `SHA256SUMS.txt`; Web SHA-384 SRI + Caddy strict HTTP CSP | Verify Web Companion via `just verify-web-build-sri` before packaging tarball; host static `/srv/web` strictly behind [`infra/caddy/Caddyfile`](../../infra/caddy/Caddyfile). |

### 4.2 End-User & Community Steward Verification Commands

Any community steward or member can independently verify a downloaded release before distributing it locally:

```bash
# 1. Verify SHA256SUMS.txt cryptographic signatures (at least ONE; recommended BOTH)
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
minisign -Vm SHA256SUMS.txt -P "<PROJECT_RELEASE_MINISIGN_PUBKEY>" -x SHA256SUMS.txt.minisig

# 2. Verify downloaded APK matches signed SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt

# 3. Verify Android APK v2+v3 signature & pinned certificate fingerprint (v1 MUST be false)
apksigner verify --verbose --print-certs --min-sdk-version 24 \
  "org.kijiji.community-${RELEASE_TAG}-foss-arm64-v8a.apk"
```

### 4.3 Release Key Compromise, Rotation & Emergency Revocation Playbook

Because signing keys are physically isolated across distinct cryptographic roles, a compromise of one key does **not** silently compromise the others:

| Compromised Key | Blast Radius | Immediate Containment & Rotation Procedure (`security-auditor` + Human Operator Required) |
|---|---|---|
| **OpenPGP Release Key** | Attacker could sign forged `SHA256SUMS.txt.asc` manifests (cannot forge `minisign`, Nostr `npub`, or Android APK signature). | 1. Publish pre-generated OpenPGP revocation certificate (`gpg --import revocation.asc` -> push to keyservers, Git repo `KEYS.md`, and website).<br>2. Publish emergency notice signed by intact **`minisign`** key AND pinned **Nostr Release `npub`**.<br>3. Generate new hardware-backed OpenPGP key, cross-sign with `minisign` + Nostr `npub`, and re-sign active `SHA256SUMS.txt`. |
| **`minisign` Release Key** | Attacker could sign forged `SHA256SUMS.txt.minisig` files (cannot forge OpenPGP, Nostr `npub`, or APK signature). | 1. Publish signed revocation advisory via intact **OpenPGP** key AND **Nostr Release `npub`**.<br>2. Rotate `<PROJECT_RELEASE_MINISIGN_PUBKEY>` across Direct Releases, Community Relay Mirrors, and verification docs; re-sign active `SHA256SUMS.txt`. |
| **Nostr Release `npub`** | Attacker could publish forged `kind:30063` release announcements on Zapstore/Nostr (cannot forge APK signature or OpenPGP/`minisign`). | 1. Publish immediate revocation & new Release `npub` attestation signed by **OpenPGP + `minisign`** across website, Git releases, and Community Owner `#announcements`.<br>2. Coordinate with Zapstore maintainers to revoke/re-pin the compromised `npub` before publishing the next release event. |
| **Android APK Signing Key** *(Highest Severity)* | Attacker could sign trojanized updates installable over `org.kijiji.community` if users skip `SHA256SUMS.txt` verification. | 1. Immediately halt all release promotions and broadcast a `P0` warning signed by **OpenPGP + `minisign` + Nostr Release `npub`** instructing communities to verify `SHA256SUMS.txt` and pause unverified APK updates.<br>2. **If APK v3 signing key rotation is feasible (uncompromised original lineage / Android 9+):** generate a new offline hardware-backed signing key and issue a v3 `apksigner rotate` lineage certificate.<br>3. **If full key exfiltration occurred:** immediately notify F-Droid, Zapstore, and Obtainium maintainers; cut an emergency security release with a clean Human-approved migration plan (backup BIP-39 Bitcoin seed + Nostr `nsec` via Decision A2 export -> clean install verified new signing cert -> restore keys) so zero member funds or identities are lost. |
| **OCI `Cosign` Key** | Attacker could sign rogue OCI image tags (cannot alter `@sha256:` digests pinned in `SHA256SUMS.txt`). | 1. Revoke `Cosign` public key in release docs & verification policies via OpenPGP + `minisign` + Nostr advisory.<br>2. Rotate to a new hardware-backed `Cosign` key and re-sign verified `@sha256:` image digests. |

---

## 5. Live Slice 5.4d Local Reproducibility Verification Evidence (`GC5-09`)

> [!IMPORTANT]
> **Status:** **`LIVE UNSIGNED --network=none DUAL-CONTAINER VERIFICATION PASSED — UNANIMOUS 4/4 INDEPENDENT GATE PASS (2026-12-15)`** — Recorded verbatim from the clean-room live run (`Exit 0`, total dual-run duration **`6m 03s`**, **`0` lingering containers**, `0` Critical/High/Medium open findings; historical `SEC-P5S4D-05` [Low] subsequently **CLOSED in Fase C on `2026-12-28`** via `CMDLINE_TOOLS_SHA256` + `sha256sum -c` and explicit `minSdk = maxOf(flutter.minSdkVersion, 24)`). Maintainer air-gapped / hardware signing ceremony pending Release Candidate cut (`Q5`).

- **Verification Date (UTC):** `2026-12-15` *(historical Slice 5.4d baseline cut prior to the `ADR-0006` neutral `org.kijiji.community` / `getkijiji.com` rename; the Release Candidate `--network=none` refresh & `Q5` air-gapped signing ceremony target `org.kijiji.community` on `getkijiji.com`)*
- **Verified Base Git Commit:** `2e4666b`
- **Pinned `SOURCE_DATE_EPOCH`:** `1797372880`
- **Pinned Builder Image:** `pca-reproducible-apk:slice54d` (`sha256:d808b197a66db1c401deb0f01b8273b909ef80b3453270701b75f91af2b8efce`) built from `rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc` (Flutter `3.50.2`, Android `cmdline-tools;24.0` / SDK `36` / Build-Tools `36.0.0` / NDK `28.2.13676358`, Gradle `9.5.0`)
- **Execution Isolation:** Sequential `build_A` (`--network=none --memory=4g --memory-swap=6g --cpus=2 --hostname repro-build-a -v repo:/src-run-a:ro`) -> `2 s` wall-clock offset -> `build_B` (`--network=none --memory=4g --memory-swap=6g --cpus=2 --hostname repro-build-b -v repo:/src-run-b:ro`); total dual run **`6m 03s`**, **`0` lingering containers**.
- **`SHA256SUMS.unsigned.txt`:** `396 B`, bit-for-bit identical between `build_a` and `build_b`.
- **Host-Side Bytecode & ELF Verification (`scripts/verify_reproducible_apk.mjs`):** Scans decompressed `classes*.dex` bytecode for zero GMS/Firebase/MLKit/Play Core descriptors and extracts/audits embedded `lib/<abi>/libapp_runtime.so` ELF64/ELF32 dynamic export tables (`17` prod / `0` test-harness exports) directly on the host (independent of in-container checks).
- **Static & Offline Parity Verification:**
  - `just check-governance` **`Exit 0`** (`verify_reproducible_apk.test.mjs` `5/5 PASS`, `--audit-static-only` `PASS` across `27` files, `check_governance_ci.mjs` `6/6 PASS`, `0` CI/builder signing keys).
  - `dart analyze --fatal-infos`: **`0` issues**.
  - `flutter test --no-pub --concurrency=4`: **`88/88 PASS`**.

| Target Artifact | `SHA-256(build_A) == SHA-256(build_B)` (Verified Bit-for-Bit Identical) | Size (`<= 35 MB`) | Structure, Alignment & Purity Audit | Verdict |
|---|---|---|---|---|
| **`foss-arm64-v8a-unsigned.apk`** | `53e039b30b25c0eaf452fac8c1c352d14be9714afe48b6cf93b853db40867b4b` | **`26,265,475 B`** (`25.05 MiB`) | `161` canonical entries, `zipalign -c -P 16 4` PASS, `0` GMS/Firebase/MLKit/Crashlytics, `0` v1/v2/v3/v4 signing blocks | **`PASS`** |
| **`foss-armeabi-v7a-unsigned.apk`** | `17a0e0ba874b33dc3bcf7755f317d5dd8e2c1fa3c78e266ec3cc8fa8131aa20d` | **`23,557,757 B`** (`22.47 MiB`) | `161` canonical entries, `zipalign -c -P 16 4` PASS, `0` GMS/Firebase/MLKit/Crashlytics, `0` v1/v2/v3/v4 signing blocks | **`PASS`** |
| **`jniLibs/arm64-v8a/libapp_runtime.so`** | `a9b1c139329eb4b9bfc90f17c305e5d9908d5bd8b70d0aa21193ad9bc525b648` | Embedded in `arm64-v8a` APK | `ELF64(LE)`: **`17` prod / `0` test-harness / `0` undeclared exports** | **`PASS`** |
| **`jniLibs/armeabi-v7a/libapp_runtime.so`** | `179af31d2c8d09220d243d088dcdd2fb327078962d5a8ec643f5c993e88e4ea3` | Embedded in `armeabi-v7a` APK | `ELF32(LE)`: **`17` prod / `0` test-harness / `0` undeclared exports** | **`PASS`** |

### Independent Verifier Sign-Off (`author != verifier`)
- **`deploy-ops` Runbook & Evidence Author:** `RECORDED — 2026-12-15` *(does not self-approve)*
- **`security-auditor` Independent Verification (`GC5-09`):** `[x] PASS — 2026-12-15` ([`sec-phase5-slice54d-gate.md`](../reviews/sec-phase5-slice54d-gate.md))
- **`code-reviewer` Independent Verification (`GC5-09`):** `[x] PASS — 2026-12-15` ([`cr-phase5-slice54d-gate.md`](../reviews/cr-phase5-slice54d-gate.md))
- **`qa-strategist` Independent Verification (`GC5-09`):** `[x] PASS — 2026-12-15` ([`qa-phase5-slice54d-gate.md`](../reviews/qa-phase5-slice54d-gate.md))
- **`deploy-ops` Independent Verifier (`author != verifier`, `GC5-09`):** `[x] PASS — 2026-12-15` ([`ops-phase5-slice54d-gate.md`](../reviews/ops-phase5-slice54d-gate.md))
- **Human Operator RC Hardware Signing Ceremony (`Q5`):** `[ ] PENDING RELEASE CANDIDATE CUT`
