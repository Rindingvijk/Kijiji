#!/usr/bin/env bash
set -euo pipefail
umask 022

export TZ=UTC
export LC_ALL=C.UTF-8
export LANG=C.UTF-8
export CI=true
export FLUTTER_SUPPRESS_ANALYTICS=true
export ANDROID_HOME=/opt/android-sdk
export ANDROID_SDK_ROOT=/opt/android-sdk
export FLUTTER_ROOT=/opt/flutter
export PATH="/opt/flutter/bin:/usr/local/cargo/bin:/opt/android-sdk/platform-tools:/opt/android-sdk/build-tools/36.0.0:${PATH}"

PCA_SRC_DIR="${PCA_SRC_DIR:-/src}"
PCA_OUT_DIR="${PCA_OUT_DIR:-/out}"
PCA_SPARK_BUILD_MODE="${PCA_SPARK_BUILD_MODE:-offline}"
PCA_REPRODUCIBLE_FOSS_MODE="${PCA_REPRODUCIBLE_FOSS_MODE:-0}"
PCA_CONFIRM_GC5_10_MAINNET_BUILD="${PCA_CONFIRM_GC5_10_MAINNET_BUILD:-}"
WORK_DIR="/tmp/pca-work"
GRADLE_TMP="/tmp/gradle-home"
NDK_LLVM_BIN="/opt/android-sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin"
ZIPALIGN="/opt/android-sdk/build-tools/36.0.0/zipalign"

# Fail-closed PCA_SPARK_BUILD_MODE selector & Option B tiered per-ABI APK size budget
# (`ADR-0002` §7 #6, `ADR-0006` §18.4, `SEC-FC-07`):
#   - `offline` (default): `--features live-network` (`0` Spark crates; <= 35 MiB / 36,700,160 B)
#   - `regtest`:           `--features live-spark-sdk` (`LiveSparkNetwork::Regtest`, <= 50 MiB / 52,428,800 B)
#   - `mainnet`:           FAILS CLOSED unless `PCA_CONFIRM_GC5_10_MAINNET_BUILD=YES` -> `--features live-spark-mainnet` (<= 50 MiB / 52,428,800 B)
#   - anything else:       FAILS CLOSED (zero raw echo)
case "${PCA_SPARK_BUILD_MODE}" in
  offline)
    RUST_FEATURES="live-network"
    MAX_APK_BYTES=36700160
    MAX_APK_MB_LABEL="35 MiB"
    ;;
  regtest)
    RUST_FEATURES="live-spark-sdk"
    MAX_APK_BYTES=52428800
    MAX_APK_MB_LABEL="50 MiB"
    ;;
  mainnet)
    if [[ "${PCA_CONFIRM_GC5_10_MAINNET_BUILD}" != "YES" ]]; then
      echo "FATAL: PCA_SPARK_BUILD_MODE=mainnet requires explicit PCA_CONFIRM_GC5_10_MAINNET_BUILD=YES" >&2
      exit 1
    fi
    RUST_FEATURES="live-spark-mainnet"
    MAX_APK_BYTES=52428800
    MAX_APK_MB_LABEL="50 MiB"
    ;;
  *)
    echo "FATAL: unrecognized PCA_SPARK_BUILD_MODE (expected 'offline', 'regtest', or 'mainnet')" >&2
    exit 1
    ;;
esac

# Keyless GC5-09 FOSS guard (`ADR-0003` §4.1 #2 (j), `CR-P3-07`, `SEC-FC-07`):
# Keyless reproducible FOSS builds and default `offline` mode MUST fail closed if PCA_BREEZ_API_KEY is set.
# For operator-invoked `regtest`/`mainnet` builds, forward strictly via `--dart-define` without ever echoing it.
FLUTTER_DART_DEFINES=()
BREEZ_KEY_INJECTED="false"
if [[ -n "${PCA_BREEZ_API_KEY:-}" ]]; then
  if [[ "${PCA_REPRODUCIBLE_FOSS_MODE}" == "1" || "${PCA_SPARK_BUILD_MODE}" == "offline" ]]; then
    echo "FATAL: PCA_BREEZ_API_KEY must be unset/empty in keyless GC5-09 reproducible FOSS or offline build mode" >&2
    exit 1
  fi
  FLUTTER_DART_DEFINES+=( "--dart-define=PCA_BREEZ_API_KEY=${PCA_BREEZ_API_KEY}" )
  BREEZ_KEY_INJECTED="true"
fi

if [[ ! -d "$PCA_SRC_DIR" ]]; then
  echo "FATAL: PCA_SRC_DIR '$PCA_SRC_DIR' does not exist" >&2
  exit 1
fi

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if [[ -d "$PCA_SRC_DIR/.git" ]]; then
    SOURCE_DATE_EPOCH="$(git -c safe.directory='*' -C "$PCA_SRC_DIR" log -1 --format=%ct)"
  else
    echo "FATAL: SOURCE_DATE_EPOCH must be set when PCA_SRC_DIR has no .git directory" >&2
    exit 1
  fi
fi
export SOURCE_DATE_EPOCH

echo "=== Hermetic Reproducible FOSS Android APK Build (GC5-09) ==="
echo "PCA_SRC_DIR=${PCA_SRC_DIR}"
echo "PCA_OUT_DIR=${PCA_OUT_DIR}"
echo "PCA_SPARK_BUILD_MODE=${PCA_SPARK_BUILD_MODE}"
echo "RUST_FEATURES=${RUST_FEATURES}"
echo "MAX_APK_BUDGET=${MAX_APK_MB_LABEL} (${MAX_APK_BYTES} B)"
echo "PCA_REPRODUCIBLE_FOSS_MODE=${PCA_REPRODUCIBLE_FOSS_MODE}"
echo "BREEZ_KEY_INJECTED=${BREEZ_KEY_INJECTED}"
echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
echo "HOSTNAME=$(hostname)"

rm -rf "$WORK_DIR" "$GRADLE_TMP"
mkdir -p "$WORK_DIR" "$PCA_OUT_DIR" "$GRADLE_TMP/init.d"

# 1. Copy clean source tree into canonical WORK_DIR so host mount paths never leak into artifacts.
tar -C "$PCA_SRC_DIR" \
  --exclude='./.git' \
  --exclude='./target' \
  --exclude='./apps/client_flutter/build' \
  --exclude='./apps/client_flutter/.dart_tool' \
  --exclude='./apps/client_flutter/android/.gradle' \
  --exclude='./apps/client_flutter/android/local.properties' \
  --exclude='./apps/client_flutter/android/app/src/main/jniLibs' \
  --exclude='./.tmp*' \
  -cf - . | tar -C "$WORK_DIR" -xf -

# Normalize all working-tree timestamps to SOURCE_DATE_EPOCH for bit-for-bit determinism.
find "$WORK_DIR" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# 2. Configure strictly offline Gradle home backed by read-only pre-baked dependency cache.
cp -a /opt/pca-cache/gradle-home/wrapper "$GRADLE_TMP/wrapper"
cat > "$GRADLE_TMP/init.d/00-offline.gradle" <<'EOF'
gradle.startParameter.setOffline(true)
EOF

# 3. Cross-compile Rust `crates/app-runtime` (production `live-network` features ONLY — zero test-ffi-harness!).
export CARGO_HOME=/opt/pca-cache/cargo-home
export CARGO_TARGET_DIR="${WORK_DIR}/target"
export CARGO_BUILD_JOBS=2
export CARGO_PROFILE_RELEASE_OPT_LEVEL=z
export CARGO_PROFILE_RELEASE_LTO=true
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export CARGO_PROFILE_RELEASE_STRIP=symbols
export CARGO_PROFILE_RELEASE_PANIC=abort
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${NDK_LLVM_BIN}/aarch64-linux-android24-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="${NDK_LLVM_BIN}/armv7a-linux-androideabi24-clang"
export CC_aarch64_linux_android="${NDK_LLVM_BIN}/aarch64-linux-android24-clang"
export AR_aarch64_linux_android="${NDK_LLVM_BIN}/llvm-ar"
export CC_armv7_linux_androideabi="${NDK_LLVM_BIN}/armv7a-linux-androideabi24-clang"
export AR_armv7_linux_androideabi="${NDK_LLVM_BIN}/llvm-ar"
# Note: -DSQLITE_OMIT_LOAD_EXTENSION=1 is intentionally omitted because sqlx-sqlite-0.8.6 links sqlite3_load_extension; SQLite disables dynamic extension loading by default at runtime.
export ZERO_AR_DATE=1
export CFLAGS_aarch64_linux_android="-ffile-prefix-map=${WORK_DIR}=/pca-src -ffile-prefix-map=/opt/pca-cache/cargo-home=/pca-cargo -ffile-prefix-map=/opt/android-sdk=/pca-ndk -g0 -fvisibility=hidden -DSQLITE_DQS=0 -DSQLITE_SECURE_DELETE=1"
export CFLAGS_armv7_linux_androideabi="${CFLAGS_aarch64_linux_android}"
export RUSTFLAGS="--remap-path-prefix=${WORK_DIR}=/pca-src --remap-path-prefix=/opt/pca-cache/cargo-home=/pca-cargo --remap-path-prefix=/opt/android-sdk=/pca-ndk --remap-path-prefix=/usr/local/rustup=/pca-rustup --remap-path-prefix=/usr/local/cargo=/pca-cargo-sys -C symbol-mangling-version=v0 -C link-arg=-Wl,--build-id=none"

echo "--- [1/4] Cross-compiling Rust app-runtime (--features ${RUST_FEATURES}, arm64-v8a & armeabi-v7a, offline/frozen/locked) ---"
(
  cd "$WORK_DIR"
  cargo build -p app-runtime --features "${RUST_FEATURES}" --release --offline --frozen --locked --target aarch64-linux-android
  cargo build -p app-runtime --features "${RUST_FEATURES}" --release --offline --frozen --locked --target armv7-linux-androideabi
)

JNILIBS_DIR="${WORK_DIR}/apps/client_flutter/android/app/src/main/jniLibs"
mkdir -p "${JNILIBS_DIR}/arm64-v8a" "${JNILIBS_DIR}/armeabi-v7a"
cp "${WORK_DIR}/target/aarch64-linux-android/release/libapp_runtime.so" "${JNILIBS_DIR}/arm64-v8a/libapp_runtime.so"
cp "${WORK_DIR}/target/armv7-linux-androideabi/release/libapp_runtime.so" "${JNILIBS_DIR}/armeabi-v7a/libapp_runtime.so"
chmod 0644 "${JNILIBS_DIR}/arm64-v8a/libapp_runtime.so" "${JNILIBS_DIR}/armeabi-v7a/libapp_runtime.so"
touch -d "@${SOURCE_DATE_EPOCH}" "${JNILIBS_DIR}/arm64-v8a/libapp_runtime.so" "${JNILIBS_DIR}/armeabi-v7a/libapp_runtime.so"

echo "--- [2/4] Auditing ELF dynamic export tables (SEC-P4S3-01: 17 prod / 0 test exports) ---"
node "${WORK_DIR}/scripts/check_prod_ffi_exports.mjs" --dir "${JNILIBS_DIR}/arm64-v8a"
node "${WORK_DIR}/scripts/check_prod_ffi_exports.mjs" --dir "${JNILIBS_DIR}/armeabi-v7a"

# 4. Build Flutter release FOSS split-per-ABI unsigned APKs strictly offline.
echo "--- [3/4] Building Flutter FOSS release APKs (arm64-v8a & armeabi-v7a, offline) ---"
FLUTTER_DIR="${WORK_DIR}/apps/client_flutter"
cat > "${FLUTTER_DIR}/android/local.properties" <<'EOF'
sdk.dir=/opt/android-sdk
flutter.sdk=/opt/flutter
EOF
touch -d "@${SOURCE_DATE_EPOCH}" "${FLUTTER_DIR}/android/local.properties"

export PUB_CACHE=/opt/pca-cache/pub-cache
export GRADLE_USER_HOME="$GRADLE_TMP"
export GRADLE_RO_DEP_CACHE=/opt/pca-cache/gradle-home/caches
export GRADLE_OPTS="-Xmx1536m -Dorg.gradle.daemon=false -Dorg.gradle.workers.max=2"

(
  cd "$FLUTTER_DIR"
  flutter --suppress-analytics --no-version-check pub get --offline
  flutter --suppress-analytics --no-version-check build apk \
    --release \
    --flavor foss \
    --split-per-abi \
    --no-pub \
    --target-platform android-arm64,android-arm \
    ${FLUTTER_DART_DEFINES[@]+"${FLUTTER_DART_DEFINES[@]}"}
)

# 5. Canonicalize & 16 KiB zipalign both unsigned APKs and emit sorted SHA-256 manifest.
echo "--- [4/4] Canonicalizing & zipaligning unsigned APKs (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}) ---"
for ABI in arm64-v8a armeabi-v7a; do
  RAW_APK="${FLUTTER_DIR}/build/app/outputs/flutter-apk/app-${ABI}-foss-release.apk"
  if [[ ! -f "$RAW_APK" ]]; then
    RAW_APK="${FLUTTER_DIR}/build/app/outputs/apk/foss/release/app-foss-${ABI}-release-unsigned.apk"
  fi
  if [[ ! -f "$RAW_APK" ]]; then
    echo "FATAL: Expected built APK not found for ABI ${ABI}" >&2
    ls -la "${FLUTTER_DIR}/build/app/outputs/flutter-apk" || true
    exit 1
  fi

  CANON_APK="/tmp/canon-${ABI}.apk"
  FINAL_APK="${PCA_OUT_DIR}/foss-${ABI}-unsigned.apk"
  python3 /usr/local/bin/canonicalize_apk.py \
    --input "$RAW_APK" \
    --output "$CANON_APK" \
    --source-date-epoch "$SOURCE_DATE_EPOCH"
  "$ZIPALIGN" -P 16 -f 4 "$CANON_APK" "$FINAL_APK"
  "$ZIPALIGN" -c -P 16 4 "$FINAL_APK"
  APK_BYTES="$(wc -c < "$FINAL_APK")"
  if (( APK_BYTES > MAX_APK_BYTES )); then
    echo "FATAL: ${ABI} APK size (${APK_BYTES} B) exceeds ${MAX_APK_MB_LABEL} budget (${MAX_APK_BYTES} B)" >&2
    exit 1
  fi
  chmod 0644 "$FINAL_APK"
  touch -d "@${SOURCE_DATE_EPOCH}" "$FINAL_APK"
  rm -f "$CANON_APK"
done

# Emit deterministic sorted SHA256SUMS.unsigned.txt for both APKs + both .so libraries.
{
  printf '%s  %s\n' "$(sha256sum "${PCA_OUT_DIR}/foss-arm64-v8a-unsigned.apk" | awk '{print $1}')" "foss-arm64-v8a-unsigned.apk"
  printf '%s  %s\n' "$(sha256sum "${PCA_OUT_DIR}/foss-armeabi-v7a-unsigned.apk" | awk '{print $1}')" "foss-armeabi-v7a-unsigned.apk"
  printf '%s  %s\n' "$(sha256sum "${JNILIBS_DIR}/arm64-v8a/libapp_runtime.so" | awk '{print $1}')" "jniLibs/arm64-v8a/libapp_runtime.so"
  printf '%s  %s\n' "$(sha256sum "${JNILIBS_DIR}/armeabi-v7a/libapp_runtime.so" | awk '{print $1}')" "jniLibs/armeabi-v7a/libapp_runtime.so"
} | LC_ALL=C sort -k2,2 > "${PCA_OUT_DIR}/SHA256SUMS.unsigned.txt"
chmod 0644 "${PCA_OUT_DIR}/SHA256SUMS.unsigned.txt"
touch -d "@${SOURCE_DATE_EPOCH}" "${PCA_OUT_DIR}/SHA256SUMS.unsigned.txt"

echo "=== Build Complete ==="
cat "${PCA_OUT_DIR}/SHA256SUMS.unsigned.txt"
