# Project_Communty_App — Hermetic `--network=none` Reproducible FOSS Android APK Builder (GC5-09)
# Governed by ADR-0002 §4 #2, ADR-0005 §4 #4, ADR-0006 §18.4, SEC-P3-04, SEC-P5S4D-05, SEC-FC-07:
#   - Digest-pinned Rust 1.100.1 Bookworm base + SHA-256 verified Flutter 3.50.2 & Android SDK 36 / NDK 28.2.13676358
#   - Pinned Debian Bookworm `protobuf-compiler` (`protoc`) + `libprotobuf-dev` for offline `--network=none` Spark protobuf builds
#   - Pre-baked read-only offline caches under /opt/pca-cache/ (Cargo, Pub, Gradle)
#   - Zero signing keystores, zero CI signing secrets, zero Breez API keys, zero GMS/Firebase/Play Services dependencies

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8 \
    CI=true \
    FLUTTER_SUPPRESS_ANALYTICS=true \
    FLUTTER_ROOT=/opt/flutter \
    ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    PATH="/opt/flutter/bin:/opt/android-sdk/cmdline-tools/latest/bin:/opt/android-sdk/platform-tools:/opt/android-sdk/build-tools/36.0.0:${PATH}"

# 1. Install pinned Debian Bookworm build dependencies (Java 17, Node.js, Python 3, Clang/LLD, protoc, ZIP/Git).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openjdk-17-jdk-headless \
        curl \
        ca-certificates \
        git \
        unzip \
        xz-utils \
        python3 \
        nodejs \
        zip \
        file \
        clang \
        lld \
        pkg-config \
        protobuf-compiler \
        libprotobuf-dev \
        libglu1-mesa \
    && rm -rf /var/lib/apt/lists/*

# 2. Add Rust Android cross-compilation targets (arm64-v8a & armeabi-v7a).
RUN rustup target add aarch64-linux-android armv7-linux-androideabi

# 3a. Download, SHA-256 verify, and unpack Flutter 3.50.2 stable Linux SDK (cached layer).
ARG FLUTTER_URL="https://storage.googleapis.com/flutter_infra_release/releases/stable/linux/flutter_linux_3.50.2-stable.tar.xz"
ARG FLUTTER_SHA256="7a625ddf6a3370342e36e9a8b81092150f02455457ba81a17286e1ad0fd71462"
RUN curl -fsSL "${FLUTTER_URL}" -o /tmp/flutter.tar.xz \
    && echo "${FLUTTER_SHA256}  /tmp/flutter.tar.xz" | sha256sum -c - \
    && mkdir -p /opt \
    && tar -xf /tmp/flutter.tar.xz -C /opt \
    && rm -f /tmp/flutter.tar.xz

# 3b. Configure offline/no-analytics Flutter & Dart settings and precache Android engine artifacts.
RUN git config --global --add safe.directory /opt/flutter \
    && flutter --suppress-analytics --no-version-check config --no-analytics --no-cli-animations \
    && dart --disable-analytics \
    && flutter --suppress-analytics --no-version-check precache --android

# 4. Install & SHA-256 verify Android cmdline-tools 24.0 (`SEC-P5S4D-05` closure) and pin SDK 36 + Build-Tools 36.0.0 + NDK 28.2.13676358.
ARG CMDLINE_TOOLS_URL="https://dl.google.com/android/repository/commandlinetools-linux-17093898_latest.zip"
ARG CMDLINE_TOOLS_SHA256="c71a5ad028f8cd0ed744b0876beb0007f93d082a7ba3e215685bb2b6420da9d3"
RUN curl -fsSL "${CMDLINE_TOOLS_URL}" -o /tmp/cmdline-tools.zip \
    && echo "${CMDLINE_TOOLS_SHA256}  /tmp/cmdline-tools.zip" | sha256sum -c - \
    && mkdir -p /opt/android-sdk/cmdline-tools /tmp/ct \
    && unzip -q /tmp/cmdline-tools.zip -d /tmp/ct \
    && mv /tmp/ct/cmdline-tools /opt/android-sdk/cmdline-tools/latest \
    && rm -rf /tmp/ct /tmp/cmdline-tools.zip \
    && (set +o pipefail; yes | /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/opt/android-sdk --licenses >/dev/null) \
    && /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/opt/android-sdk \
        "platform-tools" \
        "platforms;android-36" \
        "build-tools;36.0.0" \
        "ndk;28.2.13676358"

# 5. Pre-bake strictly offline Cargo, Pub, and Gradle dependency caches into /opt/pca-cache/
#    (including pinned pure-FOSS Apache-2.0 CameraX 1.4.2, ZXing 3.5.3, and Biometric 1.1.0 Maven artifacts),
#    fail closed if any GMS/Firebase/MLKit artifact enters the Gradle cache (`SEC-SJ-09`),
#    then remove all temporary warmup workspace files and mutable Gradle daemon/build-cache state.
COPY Cargo.toml Cargo.lock /tmp/warmup/
COPY crates /tmp/warmup/crates
COPY services /tmp/warmup/services
COPY migrations /tmp/warmup/migrations
COPY tests /tmp/warmup/tests
COPY apps/client_flutter /tmp/warmup/apps/client_flutter

RUN mkdir -p /opt/pca-cache/cargo-home /opt/pca-cache/pub-cache /opt/pca-cache/gradle-home \
    && (cd /tmp/warmup && CARGO_HOME=/opt/pca-cache/cargo-home cargo fetch --locked \
        --target x86_64-unknown-linux-gnu \
        --target aarch64-linux-android \
        --target armv7-linux-androideabi) \
    && printf 'sdk.dir=/opt/android-sdk\nflutter.sdk=/opt/flutter\n' > /tmp/warmup/apps/client_flutter/android/local.properties \
    && (cd /tmp/warmup/apps/client_flutter \
        && PUB_CACHE=/opt/pca-cache/pub-cache flutter --suppress-analytics --no-version-check pub get --enforce-lockfile \
        && PUB_CACHE=/opt/pca-cache/pub-cache \
           GRADLE_USER_HOME=/opt/pca-cache/gradle-home \
           GRADLE_OPTS="-Xmx1536m -Dorg.gradle.daemon=false -Dorg.gradle.workers.max=2" \
           flutter --suppress-analytics --no-version-check build apk \
             --release \
             --flavor foss \
             --split-per-abi \
             --no-pub \
             --target-platform android-arm64,android-arm) \
    && bad_gradle_deps="$(find /opt/pca-cache/gradle-home/caches -maxdepth 6 \( \
            -path '*/com.google.android.gms*' -o \
            -path '*/com.google.firebase*' -o \
            -path '*/com.google.mlkit*' \
        \) -print)" \
    && if [ -n "${bad_gradle_deps}" ]; then \
        echo "FATAL [SEC-SJ-09]: Forbidden GMS/Firebase/MLKit artifact in offline Gradle cache:" >&2; \
        printf '%s\n' "${bad_gradle_deps}" >&2; \
        exit 1; \
    fi \
    && rm -rf /tmp/warmup \
        /opt/pca-cache/gradle-home/daemon \
        /opt/pca-cache/gradle-home/caches/build-cache-* \
        /opt/pca-cache/gradle-home/caches/journal-* \
        /opt/pca-cache/gradle-home/.tmp \
    && find /opt/pca-cache/gradle-home/caches -name '*.lock' -delete \
    && find /opt/pca-cache/gradle-home/caches -name 'gc.properties' -delete

# 6. Install hermetic build entrypoint and deterministic ZIP canonicalizer (normalize LF line endings).
COPY .ci/reproducible-apk/build_reproducible_apk.sh /usr/local/bin/build_reproducible_apk.sh
COPY .ci/reproducible-apk/canonicalize_apk.py /usr/local/bin/canonicalize_apk.py
RUN sed -i 's/\r$//' /usr/local/bin/build_reproducible_apk.sh /usr/local/bin/canonicalize_apk.py \
    && chmod 0755 /usr/local/bin/build_reproducible_apk.sh /usr/local/bin/canonicalize_apk.py \
    && chown -R 0:0 /opt/flutter/bin/cache /opt/flutter/packages/flutter_tools

WORKDIR /out
ENTRYPOINT ["/usr/local/bin/build_reproducible_apk.sh"]
