# Phase 4 Slice 2 — Independent Security Gate Report (`security-auditor`)

- **Date (UTC):** `2026-12-10`
- **Role:** `security-auditor` (`author != verifier`, read-only audit + targeted re-verification)
- **Baseline:** Post-`b259364` (Phase 4 Slice 2: Structural EXIF/Polyglot Stripper, Jailed `lopdf 0.42` PDF Sanitizer Worker, Dual-Scope Nostr WS Client, Real Rust `cdylib` <-> Flutter `dart:ffi` Bridge & Slice 1 Follow-Up Closures `SEC-P4S1-FU1`..`FU3`)
- **Final Exit Status:** **`PASS_WITH_CONDITIONS`** (**`0` Critical, `0` High, `0` Medium**; 2 `Low` carry-forwards tracked for Slice 3 / Stage 6)

---

## 1. Initial Audit Findings -> Verified Closed on Re-Verification

| ID | Initial Severity | Final Status | Verified Evidence (`file:line`) |
|---|---|---|---|
| `SEC-P4S2-01` | `High` (Blocking) | **CLOSED** | `crates/adapter-relay-sync/src/lib.rs:124-129, 181-226, 236-315` — Production `connect_and_authenticate` takes single canonicalized `wss://` URL, dials that exact host with bounded `WebSocketConfig` (`512 KiB` msg / `64 KiB` frame), enforces `challenge.len() >= 16`, verifies `OK.event_id == auth_ev.id`; `connect_and_authenticate_loopback` strictly restricts `ws://` to `127.0.0.1:` / `[::1]:`. |
| `SEC-P4S2-02` | `High` (Blocking) | **CLOSED** | `services/relay-server/src/ws_transport/mod.rs:756-905` — `promote_sanitized_pdf_to_clean` enforces `self.is_strict_quarantine()`, runs `validate_static_pdf_no_active_objects`, rejects Class `B-2`, and checks BOTH `blossom_denylist` and `backup_tombstone_ledger` (`artifact_type = 'blob'`) atomically inside the SQLite transaction. |
| `SEC-P4S2-03` | `High` (Blocking) | **CLOSED** | `services/pdf-sanitizer-worker/Cargo.toml:12` & `Cargo.lock:1120-1145` — Upgraded to `lopdf 0.42.0` (`RUSTSEC-2026-0187` patched) with `default-features = false` (`0` `rayon` anywhere in `Cargo.lock`, `0` `lopdf` in `relay-server`). `src/lib.rs:41-80, 137-190, 492-505` adds pre-parse depth guard (`<= 64`), ISO 32000 active keys (`/EF`, `/FS`, `/F`, `/UF`, `/FileAttachment`, `/Annot`, `/Annots`, `/Action`, `/A`, `/PieceInfo`, etc.), and residual `/ObjStm` rejection. `infra/seccomp/pdf-worker.json:10` allows `execve` while blocking `clone`/`clone3`/network syscalls. |
| `SEC-P4S2-04` | `High` (Blocking) | **CLOSED** | `crates/adapter-blossom-security/src/lib.rs:59-74, 78-246, 289-459` — Strict ITU-T T.81 JPEG structural walker/rewriter (`APP0 JFIF\0`, `APP2 ICC_PROFILE\0`, `APP14 Adobe` + coding segments only; strips post-`EOI` bytes), strict RFC 9649 WebP chunk allowlist (`VP8 `, `VP8L`, `VP8X`, `ALPH`, `ANIM`, `ANMF`, `ICCP`), PNG/WebP trailing-byte truncation, and `assert_image_metadata_clean` failing closed on `stripped_segments > 0 || stripped_trailing_bytes > 0 || res.bytes != raw`. |
| `SEC-P4S2-05` | `High` (Blocking) | **CLOSED** | `services/relay-server/src/ws_transport/mod.rs:81, 1287-1342, 1947-1955` — Explicit `Instant::now() >= pre_auth_deadline` check BEFORE polling receiver, `MAX_PRE_AUTH_FRAMES = 4` cap, immediate disconnect on pre-AUTH non-Text frames, and `250 ms` bounded `writer_task` flush + `abort()`. |
| `SEC-P4S2-06` | `High` (Blocking) | **CLOSED** | `crates/app-runtime/src/{lib.rs:108-112, ffi_cabi.rs:68-96, 109-215, 259-292, 395-405}` — Replaced UB with `Box::into_raw(buf).cast::<u8>()`, eliminated `serde_json::Value` & `.clone()` mnemonic copies via borrowed `BackupWordsJson<'a>`, zeroized `json`/`sanitized`/`pin`, marked `cstr_to_str` `unsafe fn`, wrapped ALL `extern "C"` entrypoints in `catch_unwind`, and switched Dart FFI `usize` params to `Size`. |
| `SEC-P4S2-07` | `Medium` | **CLOSED** | `crates/adapter-relay-sync/src/lib.rs:63-122, 138-169` — Canonical host normalization defeats trailing `/`, `/ws`, `:443`, trailing `.`, uppercase, and control chars/`@`/`\`. |
| `SEC-P4S2-08` | `Medium` | **CLOSED** | `services/relay-server/src/ws_transport/mod.rs:85-99, 203-242, 2128-2142` — `O(1)` amortized FIFO `BlossomReplayCache` failing closed when saturated + per-pubkey 60s Blossom HTTP rate limiter (`<= 60/min`). |
| `SEC-P4S2-09` | `Medium` | **CLOSED** | `services/relay-server/src/ws_transport/mod.rs:1790-1822, 1981-2031` — `VerifiedMerchant` / dual-role `shop`-tag ownership binding + exact single `Host` header & `u16` port validation. |

---

## 2. Non-Blocking Tracked Conditions (`Low`, Due Slice 3 / Stage 6)
1. **`SEC-P4S2-FU1` (`Low`, Owner: `deploy-ops`, Due: Stage 6):** Pin `infra/pdf-sandbox/Dockerfile:7` (`FROM rust:1.85-alpine AS builder`) by immutable `@sha256:` digest before building/shipping container images.
2. **`SEC-P4S2-FU2` (`Low`, Owner: `implementer`, Due: Slice 3 / Stage 6):** Aggregate Decision A5 merchant active-discount & 24h broadcast counters per shop (`shop` pubkey), feature-gate `connect_and_authenticate_loopback` behind `#[cfg(any(test, feature = "test-loopback"))]` once TLS loopback/staging exists, and add a CI release-build symbol check verifying `0` `virtual_clock` exports in `cargo build --release -p app-runtime`.
