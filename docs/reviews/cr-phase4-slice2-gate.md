# Phase 4 Slice 2 — Independent Code Review Gate Report (`code-reviewer`)

- **Date (UTC):** `2026-12-10`
- **Role:** `code-reviewer` (`author != verifier`, read-only architecture, code, governance & license audit)
- **Final Exit Status:** **`PASS`** (All 4 Blocking defects `CR-P4S2-01`..`04` and all 6 Non-Blocking items `CR-P4S2-05`..`10` verified closed)

---

## 1. Remediations Verified Closed (`file:line`)
- **`CR-P4S2-01` [CLOSED]:** `services/relay-server/src/ws_transport/mod.rs:762-918` enforces `self.is_strict_quarantine()`, runs `validate_static_pdf_no_active_objects`, rejects Class `B-2`, and checks both `blossom_denylist` and `backup_tombstone_ledger` (`artifact_type = 'blob'`) atomically inside the SQLite transaction.
- **`CR-P4S2-02` & `CR-P4S2-09` [CLOSED]:** `services/pdf-sanitizer-worker/Cargo.toml:10-12` upgrades to `lopdf = { version = "0.42", default-features = false }` (`RUSTSEC-2026-0187` closed; `0` `rayon` in `Cargo.lock`; `0` `lopdf` in `relay-server`; single `tokio-tungstenite 0.29.0`). `infra/seccomp/pdf-worker.json:10` adds `execve` while keeping `clone`/`clone3` blocked. `src/lib.rs` reuses `core_types::PDF_MAX_PAGES` and offloads sanitization onto `tokio::task::spawn_blocking`. `justfile` adds `--offline` to Clippy and `cargo tree`.
- **`CR-P4S2-03` [CLOSED]:** `crates/adapter-relay-sync/src/lib.rs:63-315, 545` normalizes bare hosts in `PublicRelayGuard`, enforces single-URL canonical `wss://` dialing in `connect_and_authenticate`, restricts `connect_and_authenticate_loopback` strictly to `127.0.0.1:` / `[::1]:`, verifies `challenge.len() >= 16` + `OK.event_id == auth_ev.id` + absolute deadlines + BIP-340 signatures on inbound `EVENT`s.
- **`CR-P4S2-04` [CLOSED]:** `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md:150, 201-202` and `.agents/hooks/guard.mjs:114, 153` + `guard.test.mjs:34, 44, 62` are 1:1 synced (`infra/compose/**` ONLY in Tier 2; explicit `crates/app-runtime/src/ffi_cabi.rs` and `**/pubspec.lock` in Tier 1).
- **`CR-P4S2-05`..`CR-P4S2-08`, `CR-P4S2-10` [CLOSED]:** Added `core-custody` wrong-PIN-at-`i64::MAX - 1` lockout test; strict ITU-T T.81 JPEG & RFC 9649 WebP allowlists + trailing-byte rejection in `adapter-blossom-security`; zeroized FFI buffers & borrowed `BackupWordsJson<'a>` in `ffi_cabi.rs`; Dart `Size` typedefs & header comments in `rust_ffi_parity_test.dart`; `REQ` filter cap (`256`), single `Host` check, `VerifiedMerchant` `shop`-tag binding, and Decision A2 clarification at `docs/design/MOODBOARD_AND_ANTISLOP_DIRECTION.md:130`.

---

## 2. Supply-Chain & OSI License Audit (`deny.toml`)
All new transitive crates introduced by `lopdf 0.42.0` (`nom 8.0.0`, `ecb 0.1.2`, `rand 0.10.5`, `rand_core 0.10.1`, `chacha20 0.10.2`, `cpufeatures 0.3.2`, `getrandom 0.4.4`, `ttf-parser 0.25.1`, `stringprep 0.1.5`, `unicode-bidi 0.3.18`, `unicode-properties 0.1.5`, `r-efi 7.2.0`) are verified OSI-approved and permitted under `deny.toml:9-20`. `unsafe_code = "forbid"` remains active on all 12 other workspace crates, with localized `unsafe_code = "deny"` on `crates/app-runtime` (`#![allow(unsafe_code)]` confined strictly to `src/ffi_cabi.rs`).

## 3. Non-Blocking Slice 3 / Stage 6 Carry-Forwards
- Stage 6 `infra/pdf-sandbox/Dockerfile` (`ADR-0005` §7 #3): add `qpdf` static rewrite stage, digest-pin base builder image, and evaluate `/DCTDecode` Classroom PDF images.
- Slice 3 `services/relay-server` & `adapter-relay-sync`: wire `.with_graceful_shutdown(...)` in `main.rs:134`, shop-scoped Decision A5 discount counters, and `timeout_at(deadline, ...)` on `WsMessage::Pong`.
