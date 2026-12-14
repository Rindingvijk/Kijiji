# Phase 4 Finetune Round 1 — Independent Security Gate Review (`security-auditor`)

- **Verifier Role:** `security-auditor` (read-only independent audit; `author != verifier`)
- **Subagent Conversation ID:** `476c4fac-a143-4a19-b295-5802b70e176e`
- **Baseline Commit:** `cf87778`
- **Round 1 Verdict:** `BLOCKED` (`SEC-FT1-01` [High], `SEC-FT1-02` [High], `SEC-FT1-03`..`04` [Medium], `SEC-FT1-05`..`06` [Low])
- **Round 2 Final Exit Status:** **`PASS`** *(Security Veto **LIFTED** — `0` Critical, `0` High, `0` Medium, `0` Low findings remaining)*

---

## 1. Finding Closure Verification (`SEC-FT1-01`..`SEC-FT1-06`)

| Finding | Severity | Status | Verified `file:line` Evidence |
|---|---|---|---|
| **`SEC-FT1-01`** | **High** | **CLOSED** | `apps/client_flutter/lib/application/image_picker_service.dart:185-555` replaces blocklists with strict rendering allowlists matching Tier-1 `crates/adapter-blossom-security/src/lib.rs`: JPEG (`APP0 JFIF\0`, `APP2 ICC_PROFILE\0`, `APP14 Adobe` + coding markers; strips `MPF\0`/`JFXX`/`APP1`/`APP3..13`/`APP15`/`COM`/post-EOI; rejects `0x00` outside SOS, nested SOI & zero-scan), PNG (11 allowlisted chunks, `IHDR==13`, `IEND==0`, `>=1 IDAT`, post-IEND stripped), WebP (7 RFC 9649 chunks, overflow-safe `ByteData` bounds, `VP8X==10` clearing EXIF/XMP bits `0x08\|0x04`, frame chunk required, post-RIFF stripped). Covered by Test 10 (`finetune_round1_ux_test.dart:887-1089`). |
| **`SEC-FT1-02`** | **High** | **CLOSED** | `apps/client_flutter/lib/main.dart:12-14` (`containsKey('pos_display')` fails closed on empty `?pos_display=`); `customer_pos_display_screen.dart:26-87, 148-158, 225-291, 754-771` enforces 16–128 char token, `^[A-Z]{3,5}$` currency, expanded BiDi/zero-width/C0/C1 strip, strict lowercase mainnet BOLT11/Spark `inv` allowlist + `BigInt`-safe `decodeMainnetBolt11Sats()` exact match against `safeSats`, `1..=100000000` caps, `FittedBox`; `app_runtime_facade.dart:256-283` enforces `https://` `baseOrigin`. Covered by Test 11 (`finetune_round1_ux_test.dart:1091-1204`). |
| **`SEC-FT1-03`** | Medium | **CLOSED** | `image_picker_web.dart:92-136` checks `file.size > maxProfileImageBytes` before `readAsArrayBuffer`, clears `FileReader` handlers on settlement; `image_picker_service.dart:61-76` zeroizes transient device `rawBytes` in `finally`. |
| **`SEC-FT1-04`** | Medium | **CLOSED** | `app_shell.dart:1189-1203` resets all UI-held session fields on `lock_and_wipe_web_session`; Test 12 (`finetune_round1_ux_test.dart:1206-1337`) and `rust_ffi_parity_test.dart:1589-1721` verify UI wipe + byte-level `pictureBytes`/`bannerBytes` zeroization + POS token rotation. |
| **`SEC-FT1-05`** | Low | **CLOSED** | `image_picker_web.dart:36, 133-138, 163-167` uses CSP-compliant `hidden` attribute (`style-src 'self'`) and wraps `click()`/`readAsArrayBuffer()` in `try/catch`. |
| **`SEC-FT1-06`** | Low | **CLOSED** | `app_runtime_facade.dart:292-350` & `rust_ffi_runtime_facade.dart:1138-1144` restrict `detectCrossCommunitySwitchHint` strictly to structured payment `target` (ignoring free-form `memo`) and require `allowDemoInviteCode: supportsDemoBackupUnlock`. |

---

## 2. Boundary & Forward-Phase Notes
- **`DAG-03` & Supply Chain:** `0` `dart:ffi` / `lib/core/security/**` / `rust_ffi_runtime_facade.dart` imports across `lib/presentation/**`; `0` Rust changes; `0` new pub packages (`pubspec.yaml` unchanged).
- **Forward-Phase Notes (Non-Blocking):** Before replacing placeholder QR glyphs (`Icons.qr_code_2`) with real live multi-device POS QR matrices, move invoice data off `?pos_display=` URL query strings into an authenticated read-only session channel bound to `<token>`.

---

## 3. Final Gate Verdict
- **Exit Status:** **`PASS`** (Security Veto **LIFTED**).
