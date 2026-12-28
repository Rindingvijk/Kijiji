# ADR-0002: Client Platform, Multi-Surface Distribution & Shared Rust Core

- **Status:** `Accepted` *(Phase 3 Gate Unanimous PASS; Approved by Human Operator Ramon Korpel — 2026-12-10; Phase 5 Fase C §7 #6 Spark Per-ABI APK Size Budget Option B Addendum Approved by Human Operator Ramon Korpel — 2026-12-28)*
- **Date:** `2026-12-10`
- **Authors:** `architect`
- **Reviewers:** `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`, `design`
- **Phase:** `Phase 3 (Architecture & Tech-Stack Decision Gates)`

---

## 1. Context

`Project_Communty_App` serves grassroots Bitcoin circular economies in emerging markets (Kenya, Burundi, Pakistan, and beyond) on `$60–$120` low-RAM (`2–3 GB`) Android devices over intermittent 2G/3G networks, alongside iOS phones and Desktop/Web workspaces (`Educator Studio`, `Merchant Dashboard`, `Steward Desk`). Per locked Decisions `EXP-01` and `EXP-09` ([`FEATURE_EXPANSION_ROADMAP.md`](../planning/FEATURE_EXPANSION_ROADMAP.md)), the client must deliver:
1. **Installable Native Mobile Apps** (de-Googled direct Android APK + Play Store, plus iOS) using **real OS Hardware Keystore / StrongBox & Secure Enclave** for separated Bitcoin and Nostr keys (`D5` / `SEC-P1-001` / `OQ-008`).
2. **A Shared-Architecture Desktop & Web App** (Desktop using Native OS Keychain or Mobile Companion; Web strictly companion-only with **`0 bytes`** of seeds or `nsec` in browser `IndexedDB`).
3. **Full Offline-First LMS, Marketplace, Channels, Wallet & Urdu RTL** (`en`/`fr`/`sw`/`ur` RTL with strict LTR crypto/numeric isolation islands), offline audio (`<= 32 kbps`, lock-screen playback), offline flattened static PDFs (`<= 15 MB`), voice recording, EXIF stripping, and client-side search (`p95 <= 50 ms`).

This ADR selects the client UI framework, multi-platform bridge, and key-custody runtime architecture scored objectively in [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) §4.1.

---

## 2. Decision Drivers

- **Core Values (Open-Source, Decentralization & Sovereignty):** Permissive FOSS licensing, reproducible de-Googled Android APKs (`0` mandatory Google Play Services/FCM), UnifiedPush support, and zero proprietary UI/backend lock-in.
- **Product & NFR Fit (`P3-REQ-01/02/05/06/07/09`):** Single shared UI + protocol architecture across Android, iOS, Desktop, and Web; smooth 60fps performance without OOM kills on `2–3 GB` RAM Android; lean split-ABI APK size; native Urdu RTL mirroring + LTR isolation islands.
- **Security Conditions Closed (`SEC-P1-001`, `OQ-008`, `OQ-EXP-04`, `SEC-EXP-03`, `SEC-EXP-04`, `SEC-EXP-05`, `SEC-P3-04`):**
  - Hardware Keystore/StrongBox, Secure Enclave, Desktop Keychain, `FLAG_SECURE`, and `0` browser `IndexedDB` seed custody.
  - Web first-time onboarding (`OQ-EXP-04`) fails closed to mobile QR install/pair (`NIP-46`) or `NIP-07` extension (`0` fallback seed generation; `0` persistent `NIP-47` secrets; RAM-only session cache wiped on lock/unload), hardened with **Subresource Integrity (SRI)** and strict **Content-Security-Policy** (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'`; zero `'unsafe-eval'` or `'unsafe-inline'`, `SEC-P3-04`).
  - Release 1.1 `Workshop` Tools Hub (`https://`-only Board-signed URLs, `no-referrer`, zero `NIP-07`/keystore/wallet/GPS bridge) and non-clickable plain-text rendering of `AiAssistantPort` outputs (`SEC-EXP-03`, `SEC-EXP-05`).
- **R3 Automated Bug-Fixing Readiness:** Sound static typing, compile-time acyclic module boundaries (`DAG-01`–`DAG-05`), replaceable Dart FFI facade + host-dylib parity test, bundled Urdu/Latin test fonts, and sub-second offline deterministic UI/protocol tests (`flutter test --no-pub --concurrency=4`, `R3.2`, `R3.4`, `R3.5`).

---

## 3. Options Considered

Evaluated transparently in [`PHASE_3_STACK_EVALUATION_MATRIX.md`](../planning/PHASE_3_STACK_EVALUATION_MATRIX.md) §4.1 (all 4 paired with a **Shared Zero-I/O Rust Core**):

- **Option A — Flutter (Dart UI, BSD-3-Clause) + Shared Rust Protocol Core (`flutter_rust_bridge` v2): `4.69 / 5.00`**
  - *Pros:* True **`1` UI codebase** across Android, iOS, Desktop (Linux/macOS/Windows), and GA Web (WasmGC); AOT native code + Impeller renderer excels on `2–3 GB` Android; battle-tested hardware keystore (`flutter_secure_storage`), biometrics (`local_auth`), `FLAG_SECURE`, FOSS `unifiedpush` Dart plugin, lock-screen offline audio (`just_audio`/`audio_service`), voice record, offline PDF, FOSS ZXing QR, native Urdu RTL (`Directionality`/`EdgeInsetsDirectional`); sound null-safe Dart + sub-second headless `flutter test` widget/RTL/golden tests without emulators.
  - *Cons:* Flutter Web uses canvas accessibility tree (`~3–5 MB` brotli initial payload, acceptable for Desktop companion authoring); Google Stitch HTML mockups require Dart widget translation; dual Rust+Flutter CI toolchain; requires `--split-per-abi` + Rust `opt-level = "z"`, `lto = true`, `strip = true` to hold per-ABI APKs lean (`~22–32 MB`); Google remains primary corporate steward of BSD-3 Flutter SDK.
- **Option B — React Native (Expo Bare/Prebuild, MIT) + Shared Rust Core + Separate Web/Desktop (Next.js / Tauri): `3.93 / 5.00`**
  - *Pros:* Native HTML DOM accessibility on Web; 1:1 Stitch Tailwind mapping on Web; mature mobile keystore/audio plugins.
  - *Cons:* Forces **`2` UI codebases** (RN Mobile vs. React DOM Web/Desktop) or brittle `react-native-web` compromises; sprawling `node_modules` supply chain complicates F-Droid reproducible APK audits; RN `I18nManager` Urdu RTL toggle notoriously requires full Android app restart; Hermes JS VM + Rust `.so` adds RAM overhead on `2 GB` phones; TypeScript types erase at runtime.
- **Option C — Tauri v2 (TypeScript/Web UI + Shared Rust Core across Mobile/Desktop/Web, MIT/Apache-2.0): `3.80 / 5.00`**
  - *Pros:* Highest FOSS governance independence (Commons Conservancy), `1` codebase with HTML/CSS/Tailwind/Stitch fidelity, tiny Desktop binaries.
  - *Cons:* **Unacceptable 2026 emerging-market mobile risk:** HTML5 audio inside Android WebView / iOS `WKWebView` stalls on screen lock (requiring custom Kotlin `MediaSession` & Swift `AVAudioSession` plugins), fragmented outdated Android System WebViews on budget African/Pakistani OEMs, known Android edge-to-edge `safe-area-inset` & link-overlay bugs, and young mobile keystore/biometric/UnifiedPush plugin maturity.
- **Option D — Kotlin Multiplatform (KMP / Compose Multiplatform, Apache-2.0) + Shared Rust Core (UniFFI): `4.41 / 5.00`** *(Strong Runner-Up)*
  - *Pros:* Smallest Android APK (`~12–18 MB`), native Android Keystore/UnifiedPush/F-Droid ergonomics, Stable Android/iOS/Desktop Compose, strong Kotlin K2 static types.
  - *Cons:* **Compose Web (Kotlin/Wasm) remains `Beta`** in 2026 (Urdu RTL IME/shaping & Web accessibility maturing); audio/QR/PDF/voice require significantly more custom `expect`/`actual` Swift+Kotlin glue; Desktop ships bundled JRE (`~60–80 MB`).

---

## 4. Decision

**Adopt Option A: Flutter (Dart UI, BSD-3-Clause) + Shared Zero-I/O Rust Protocol Core bridged via a single `flutter_rust_bridge` v2 FFI facade (`crates/app-runtime`).**

### Binding Structural Rules Locked by This ADR
1. **Single Rust FFI Facade + Replaceable Dart Facade Interface (Zero UI Lock-In & Offline Testability — `QA-P3-02`):** 100% of `CoreProtocolEngine`, Nostr (`rust-nostr`), Spark Wallet (`breez-sdk-spark`), local SQLite cache/search, EXIF stripping, E2EE Class B-2 encryption, and 16-class R3.3 telemetry redaction live inside the **UI-agnostic Rust Core** ([`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md)). Flutter is strictly a clean presentation & OS-capability shell — cleanly replaceable in the future without rewriting protocol or financial logic. All Dart Application Controllers consume a **replaceable abstract Dart facade interface** (`AppRuntimeFacade`) placed in front of the generated `flutter_rust_bridge` v2 `crates/app-runtime` bindings so headless Dart VM tests (`flutter test --no-pub --concurrency=4`) run deterministically against in-memory Dart test doubles without native compilation, backed by a mandatory **host-dylib FFI parity test** verifying the real compiled `crates/app-runtime` library matches the Dart facade contract.
2. **Dual Android Build Flavors (Sovereignty Guarantee):**
   - **`foss` Flavor (Primary Sovereign APK):** Zero Google Play Services (`com.google.gms`), zero Firebase SDK, FOSS ZXing QR scanner (no proprietary MLKit blob), FOSS `unifiedpush` plugin, `--split-per-abi` (`arm64-v8a` & `armeabi-v7a`), reproducible `--network=none` containerized build (`ADR-0005`).
   - **`play` Flavor (Play Store Convenience):** Identical Rust Core and security invariants, adding optional FCM blind-wakeup receiver strictly behind `PushNotificationPort`.
3. **Strict Multi-Surface Key Custody, Web Onboarding & Web Companion CSP/SRI (`OQ-008`, `OQ-EXP-04`, `SEC-EXP-04`, `SEC-P3-04`):**
   - **Android:** OS Hardware Keystore / StrongBox + `FLAG_SECURE` on seed/PIN screens + optional `NIP-55` local signer.
   - **iOS:** Secure Enclave / Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, zero iCloud sync) + screenshot privacy shield.
   - **Desktop (Linux/macOS/Windows):** Native OS Keychain (`libsecret`/Keychain/Credential Manager) OR Paired Mobile Companion (`NIP-46`).
   - **Web Companion (`kIsWeb`):** First-time Web users land on a fail-closed onboarding gate offering **ONLY** (a) `"Install Mobile App & Pair via NIP-46 QR"` OR (b) `"Connect Existing NIP-07 Extension Signer"`. **`0` fallback local seed generation, `0` bytes of `BIP-39`/`nsec`/`NIP-47` persisted to `IndexedDB`/`localStorage`/Cache API.** Sensitive views (`NIP-17` DMs, `#program-mothers`, `#board-private`, Educator Homework Review Queue) live strictly in **volatile session RAM** and zeroize/wipe on sign-out, `300s` inactivity auto-lock, or tab `pagehide`/`beforeunload`.
   - **Web Companion Asset Integrity & Strict CSP (`SEC-P3-04`):** The static Web Companion shell (`apps/client_flutter/web/**`, Tier 1) and Caddy host configuration (`infra/caddy/**`, Tier 1) MUST enforce **Subresource Integrity (SRI)** hashes on all shipped bootstrap scripts/assets and serve a strict **Content-Security-Policy**: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` — **strictly ZERO `'unsafe-eval'` and ZERO `'unsafe-inline'`** (no inline bootstrap scripts or inline styles in `index.html`).
4. **Release 1.1 `Workshop` & `AiAssistantPort` UI Guardrails (`SEC-EXP-03`, `SEC-EXP-05`):**
   - `Workshop` Tools Hub permits **ONLY** Board-signed `https://` URLs (`http://`/`javascript:`/`data:` rejected), enforces `Referrer-Policy: no-referrer`, displays an external-link IP/metadata disclosure interstitial, and disables `NIP-07`, keystore, wallet, and geolocation bridges (`TOOLS_SANDBOX_BRIDGE_DENIED`).
   - `AiAssistantPort` responses (`answer_plain_text`) render strictly via a **non-clickable plain-text Flutter widget** (all `lightning:`, `nostr:`, `https://`, `http://` linkification disabled by construction) and display an explicit opt-in disclosure identifying inference destination (on-device vs. community-hosted vs. third-party).

---

## 5. Consequences

- **Positive:** Single UI codebase (`Dart`) + single protocol/server core (`Rust`) across 4 platforms; sub-second offline `flutter test --no-pub --concurrency=4` & `cargo test --workspace --offline` R3 feedback loop; zero JS bridge overhead on `$60` Android devices; instant runtime Urdu RTL switching without app restart; clean FOSS APK + UnifiedPush sovereignty.
- **Negative / Trade-Offs:** Flutter Web initial WASM download (`~3–5 MB` brotli) is heavier than bare HTML/DOM (mitigated by targeting Web primarily for Desktop authoring/steward desks + Brotli + deferred loading); Stitch HTML mockups need Dart widget mapping; per-ABI Android APKs (`~22–32 MB`) are slightly larger than pure Kotlin (`~12–18 MB`).
- **Follow-Up Actions:** `design` to sync `OQ-EXP-04` first-time Web onboarding flow and `> 24h` sats-only suppression (`SEC-EXP-05`) into `docs/design/PHASE_1_UX_AND_FLOWS.md`; Phase 4 Walking Skeleton to enforce `DAG-01`–`DAG-05` CI checks, pre-baked offline `PUB_CACHE`, bundled Urdu Nastaliq/Naskh + Latin test fonts, and `--split-per-abi` size budgets (`<= 35 MB` per ABI).

---

## 6. Security, Privacy & Operational Impact

- **Security & Privacy (`security-auditor`):** Eliminates browser `IndexedDB` seed custody (`SEC-P1-001`, `OQ-008`), closes `SEC-EXP-04` Web/shared-device cache leaks, closes `SEC-P3-04` Web Companion delivery tampering via SRI + strict CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'`; `0` `'unsafe-eval'`/`'unsafe-inline'`), closes `SEC-EXP-03` plain-text AI prompt-injection linkification, and closes `SEC-EXP-05` Tools Hub link hygiene. `crates/core-custody` zeroizes sensitive key buffers on drop and never places key material in Flutter widget trees or logs.
- **Operational Impact (`deploy-ops`):** Unified CI builds Android (`foss` + `play` split-ABI APKs), iOS, Linux/macOS/Windows Desktop, and static Web WASM bundle from one repo; single-action rollback via immutable versioned release artifacts (`ADR-0005`).
- **Blast-Radius Tier Impact (`R3.4`):** Native security glue (`android/**/security/**`, `ios/**/Security/**`, `{linux,macos,windows}/**/security/**`, `macos/**/Security/**`, `web/**`, `lib/core/security/**`), `crates/app-runtime/src/lib.rs`, `crates/app-runtime/src/security/**`, and `crates/core-custody` are **Tier 1 (Immutable)**; `lib/application/**` and `lib/features/workshop/**` are **Tier 2**; `lib/presentation/**` & `l10n/**` are **Tier 3**.

---

## 7. Verification Criteria

`qa-strategist`, `security-auditor`, `design`, and `code-reviewer` verify this ADR in Phase 3–4 via:
1. **Staged Zero Browser Seed, Sensitive Cache Spy & Web CSP/SRI Verification (`NEG-09` / `SEC-EXP-04` / `SEC-P3-04` / `QA-P3-02`):**
   - **Stage 3 (Offline Dart VM — `flutter test --no-pub --concurrency=4` with pre-baked `PUB_CACHE`):** Verifies the full **`OQ-EXP-04` 6-state Web onboarding matrix** and **`DAG-04`** conditional-compilation storage boundary spy (`0` fallback seed generation; RAM-only session state wiped on lock/sign-out/unload).
   - **Stage 3b / Stage 6 (Offline Headless Chromium — `flutter test --no-pub --platform chrome`):** Verifies against a real browser engine that **`0 bytes`** are written to `IndexedDB`, `localStorage`, or Cache API for seeds, `nsec`, `NIP-47` URIs, `NIP-17` DMs, `#program-mothers`, `#board-private`, and Homework, and verifies RAM wipe on `pagehide`/`beforeunload`.
   - **Web CSP & SRI Audit (`SEC-P3-04`):** Automated build/header assertion confirms every Web Companion script/asset carries a valid `integrity="sha384-..."` SRI attribute and HTTP response headers enforce `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'` with **`0` `'unsafe-eval'`** and **`0` `'unsafe-inline'`** directives.
2. **Replaceable Dart Facade & Host-Dylib FFI Parity (`QA-P3-02`):** Stage 3 widget/controller tests execute deterministically against the replaceable `AppRuntimeFacade` Dart interface using `flutter test --no-pub --concurrency=4` (`0` network, pre-baked `PUB_CACHE`), AND a dedicated **host-dylib FFI parity test** compiles and invokes the real `crates/app-runtime` Rust dynamic library to prove bit-for-bit behavioral parity across `NEG-01`–`NEG-14` error codes and DTO serialization.
3. **FOSS APK Purity Audit (`SEC-EXP-04`):** Automated APK inspection confirms `foss` build contains `0` `com.google.android.gms` / Firebase / MLKit classes and boots cleanly on de-Googled Android with UnifiedPush or push-disabled.
4. **Urdu RTL (Bundled Fonts — Zero `Ahem`) & WCAG AA Widget Tests (`QA-P3-02`):** Headless `flutter test --no-pub --concurrency=4` loads **bundled Urdu Nastaliq/Naskh + Latin test fonts** (strictly **no `Ahem` fallback**) and asserts `Directionality.rtl` mirroring + `TextDirection.ltr` isolation on sats/fiat, `lnbc...`, `npub...`, BIP-39 words, and bech32 addresses, `>= 44px` dock hit targets, and `>= 4.5:1` / `>= 3.0:1` contrast across all curated themes.
5. **Compile-Time Acyclic DAG & Non-Clickable AI Output (`NEG-14` / `SEC-EXP-03`):** `cargo-tree` and Dart `import_lint` fail CI if `workshop`/`ai` modules touch any Tier-1 crate; widget test confirms `lightning:`/`nostr:`/`https://` strings inside `answer_plain_text` produce `0` interactive tap handlers.
6. **Per-ABI Size Budget (`Phase 5 Fase C Option B Addendum`, Approved by Human Operator Ramon Korpel — 2026-12-28):** Retaining `useLegacyPackaging = false` (uncompressed 16 KiB Android 15 direct `mmap` alignment with zero Play Store / extraction friction) and Rust `opt-level = "z"`, `lto = true`, `strip = true`: release `arm64-v8a` and `armeabi-v7a` FOSS APKs stay **`<= 35 MiB` (`36,700,160` bytes)** for `PCA_SPARK_BUILD_MODE=offline` builds, and **`<= 50 MiB` (`52,428,800` bytes)** per ABI for Spark-enabled (`PCA_SPARK_BUILD_MODE=regtest` and `mainnet`) builds compiling `breez-sdk-spark 0.29.0` *(live hermetic `--network=none` `GC5-09` measurement: `arm64-v8a` `46.54 MB` / `44.38 MiB` and `armeabi-v7a` `39.3 MB` with `17 prod / 0 test` ELF exports, where the three uncompressed native `.so` libraries `libapp_runtime.so` `17.09 MB` + `libflutter.so` `10.82 MB` + `libapp.so` `9.00 MB` alone total `36.91 MB`)*.
