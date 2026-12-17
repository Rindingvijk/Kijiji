# Kijiji Alignment Package (`ADR-0006` + Pilot Roadmap) — Independent QA Gate Report (`qa-strategist`)

- **Verifier Role:** `qa-strategist` (independent verifier `33885408`; strictly read-only, `author != verifier`)
- **Date:** `2026-12-17`
- **Final QA Gate Verdict:** **`PASS`** (`7/7` Round 1 findings `QA-ADR6-01`..`QA-ADR6-07` verified **CLOSED**; `0` open findings; `2` non-blocking implementation notes)
- **Audited Scope:** Baseline commit `04d4928` — [`docs/adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) (`Status: Proposed`, `382` lines) and [`docs/planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md`](../planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md) (`155` lines)

---

## 1. Round 1 -> Round 2 Finding Closure Ledger (`7/7 CLOSED`)

| Finding ID | Round 1 Severity | Round 2 Status | Direct Verified Closure Evidence (`file:line`) |
|---|---|---|---|
| **`QA-ADR6-01`** | High | **CLOSED** | Deterministic offline test doubles specified across all new boundaries: `MockAiUpstreamClient`, `MockClassroomLibrarySource`, `MockReceiptPrinterAdapter` with 4 injectable fault modes (`BluetoothDisabled`, `PrinterDisconnected`, `PaperOut`, `WriteTimeout`), and `InMemoryPosDisplaySessionClient` branding mock alongside `VirtualClock` + `SeededRng` (`ADR-0006:40,222,272,349,363,372,374,377-378`). |
| **`QA-ADR6-02`** | High | **CLOSED** | Zero-GPS OS-paired Classic BT SPP/RFCOMM (`0` `BLUETOOTH_SCAN`, `0` location perms), Tier-1 pure ESC/POS stripping `0x1B`/`0x1D`, canonical `ErrorCode::ReceiptPiiViolation` (`"RECEIPT_PII_VIOLATION"`) + dedicated receipt zero-PII validator explicitly permitting `public_merchant_qr_text`, and non-blocking payment fault isolation (`ADR-0006:265-272,322,361,378`; `Roadmap:67,126`). |
| **`QA-ADR6-03`** | High | **CLOSED** | Embedded `include_str!` (`services/relay-server/src/db.rs:25-33`, `0` `.sqlx/` macro-cache dependency) 6-object `0003_*` SQLite WAL / PostgreSQL 16+ parity (expand-only + drill-only `.down.sql`, `N-1` `0002`-era compatibility, `cr_p4s5_09` parity test) executing `NEG-20`, `NEG-21`, and `NEG-22` identically on both engines (`ADR-0006:32,327-334,380`). |
| **`QA-ADR6-04`** | High | **CLOSED** | Locked constants, error codes, and caps synchronized across specs: `WOT_NEWCOMER_COOLDOWN_DAYS = 14`, `MEMBER_PHYSICAL_QR_INVITE_TTL_SECONDS = 90`, `MERCHANT_POP_RECEIPT_TTL_SECONDS = 300`, `TOURIST_SESSION_TTL_DAYS = 7`, `MAX_INVITE_TREE_DEPTH = 16`, `MAX_INVITE_TREE_REVOCATION_NODES = 500`, `WOT_ACCOUNTABILITY_PAUSE_DAYS = 30`, `MAX_ADMIN_ACTIVE_SESSIONS = 256`, `RELAY_MEMBERSHIP_DORMANT`, and `13` server `FF_*` flags (`ADR-0006:145-158,170,176-177,205,226-232,365-366,370`; `Roadmap:78-79,126`). |
| **`QA-ADR6-05`** | Medium | **CLOSED** | Classroom Fork & Adapt provenance tags preserve `upstream_event_id` and `upstream_created_at` anti-backdating parity with `crates/core-protocol-engine/src/classroom.rs:97-105`, alongside upgraded `reject_raw_html_or_script` and local-Blossom mirroring (`ADR-0006:242-246,374`). |
| **`QA-ADR6-06`** | Medium | **CLOSED** | Dark espresso `#1E1512` on Kijiji yellow `#F9C53D` (`> 10:1` WCAG AAA contrast, matching `apps/client_flutter/lib/presentation/theme.dart:13,17,32`) + `MediaQuery.disableAnimationsOf` + deterministic `5 s` fake-async timer (`0` real sleeps) + Milestone 2 host-dylib `rust_ffi_parity_test.dart`, offline `migrations/client_sqlite/` crash-restart tests, and `FakeAppRuntimeFacade` isolation for `flutter test` & Web (`kIsWeb`) (`ADR-0006:262-264,377`; `Roadmap:67,126`). |
| **`QA-ADR6-07`** | Low | **CLOSED** | Neutral-branding, Android-permission & locked `17`-export C-ABI gate `NEG-19` and bit-for-bit reproducible `--network=none` clean-room `docs-site/` `/llms.txt` & `/llms-full.txt` builds passing anti-poisoning lint (`ADR-0006:39,284-288,358-361,382`). |

---

## 2. Non-Blocking Implementation Notes (Milestones 1–3 Carry-Forward)

- Include `VirtualClock` edge assertions for `TOURIST_SESSION_TTL_DAYS = 7` (`+7d` pass / `+7d + 1s` `CLOSED` + auto-return), `NIP-98` `±60 s` skew boundaries, and zero-dep `node --test` unit checks for `apps/admin_web/**` in Stage 3 `just verify-r3-gate`.
- Wire a `cargo tree` `DAG-02` check into `justfile` atomically when scaffolding `adapter-relay-policy`, `adapter-ai-firewall`, `adapter-classroom-sync`, `adapter-ai-assistant`, and `adapter-receipt-printer` into `Cargo.toml`.

- **Final Verdict:** **`PASS`** (`7/7` Round 1 findings **CLOSED**; `0` open findings).
