# Phase 4 Slice 5 — Independent Code Review Gate (`code-reviewer`)

- **Verifier Role:** `code-reviewer` (read-only independent review; `author != verifier`)
- **Subagent Conversation ID:** `25596eca-7f37-4c8e-af7b-8966dee68fb8`
- **Baseline Commit:** `32d5b91`
- **Round 1 Verdict:** `BLOCKED` (`CR-P4S5-01`..`03` [Blocking], `CR-P4S5-04`..`05` [Medium], `CR-P4S5-06`..`08` [Low/Note])
- **Round 2 Final Exit Status:** **`PASS`** *(`0` Blocking, `0` Medium, `0` Low; all 8 items verified CLOSED with direct `file:line` evidence)*

---

## 1. Accepted-ADR, Stack, Architecture & Design Hygiene
- **Accepted ADRs (`ADR-0002`..`ADR-0005`):** Zero new external Cargo crates (`Cargo.lock` strictly workspace member `adapter-admission` only); zero new Dart pub packages (`pubspec.yaml` unchanged); `moodboard/` ignored and unreferenced; `kijiji.app` explicitly documented and UI-labeled as configurable mockup fallback (not an owned production domain).
- **Bounded Contexts & Migration Parity:** `crates/adapter-admission` implements `core_ports::AdmissionPort` with full `DAG-01` `clippy.toml`; `migrations/relay_{sqlite,postgres}/0002_handles_profiles_and_zaps.sql` have strict 1-to-1 schema parity; `DAG-03` 100% pure across all files under `apps/client_flutter/lib/presentation/**`.
- **Design Fidelity & Lifecycle Hygiene (`DESIGN.md` v2):** Borderless `22px` cards, outlined icons (zero emoji action bars), clear Personal vs Sun-Gold Shop separation, universal clickable `PublicProfileSheet`, `Key('toggle_dock_labels')` visible without scrolling at `320×640`, zero `320×640` overflow across all 6 new modals, proper `TextEditingController` disposal across all modals, and LTR monospace `trace_id:` rendering on error banners.

---

## 2. Finding Closure Verification (`CR-P4S5-01`..`CR-P4S5-08`)

| ID | Round 1 Severity | Status | Verified Direct Evidence (`file:line`) |
|---|---|---|---|
| **`CR-P4S5-01`** | **Blocking** | **CLOSED** | `services/relay-server/src/ws_transport/mod.rs:3219-3226, 3315-3328, 3675-3783, 3920-3932`: all 5 fail-open SQL queries (plus `roles_json` parsing) explicitly roll back and fail closed (`500 RELAY_UNREACHABLE` / `OK: false`). |
| **`CR-P4S5-02`** | **Blocking** | **CLOSED** | `crates/app-runtime/src/lib.rs:1454-1471, 1520-1539`, `security/mod.rs:309-355`, `ffi_cabi.rs:400-563`, `profiles_settings_sheet.dart:160-237, 854-874`: active Shop handle activation/rename & BYO fail closed without Shop vault + Shop Spend PIN (dedicated `unlockShopSpendPin`, zero Personal PIN fallback). |
| **`CR-P4S5-03`** | **Blocking** | **CLOSED** | `rust_ffi_runtime_facade.dart:1785-1813`: preserves `reserved_lud16` for display while keeping `nip05 == null` until active; verified programmatically & via mounted live-FFI `ProfilesSettingsSheet` test (`rust_ffi_parity_test.dart:1141-1150, 1424-1518`). |
| **`CR-P4S5-04`** | Medium | **CLOSED** | `ws_transport/mod.rs:3188-3355`: emits `OK: false` on every DB error path in `handle_replaceable_kind0`, lowercases `lud16`, and rejects non-null `lud16` matching `reserved_pending_backup` (`WALLET_BACKUP_REQUIRED`). |
| **`CR-P4S5-05`** | Medium | **CLOSED** | `ws_transport/mod.rs:3801-3806, 3917-3949`: rejects `active -> reserved_pending_backup` downgrade (`409`) and bumps `payout_target_updated_at_unix` only when `pinned_payout_target` changes. |
| **`CR-P4S5-06`** | Low | **CLOSED** | `wallet_contacts_sheet.dart:82-152`: strict `_strictLud16Pattern` + HTML/BiDi/zero-width/control-char rejection (`slice5_profiles_communities_dms_test.dart:749-805`). |
| **`CR-P4S5-07`** | Low | **CLOSED** | `adapter-admission/src/lib.rs:245-261, 315-358`: Steward/Owner check in `issue_invite_code` once roster populated + RFC 2606 `.example` host & `MAX_ACTIVE_INVITES` enforcement in `register_seeded_invite_code`. |
| **`CR-P4S5-08`** | Note | **CLOSED** | `app_shell.dart:805-843`: Settings header `CircleAvatar` dynamically derives `Key('settings_header_initials')` from `loadOwnProfile(isShop: false).displayName`. |

---

## 3. Non-Blocking Forward-Tracked Note
- **`CR-P4S5-09`:** `migrations/relay_postgres/0001_initial_schema.sql` remains a pre-existing baseline item to add before production PostgreSQL deployment (SQLite `0001`+`0002` and Postgres `0002` parity are clean).

---

## 4. Final Gate Verdict
- **Exit Status:** **`PASS`** (`0` Blocking, `0` Medium, `0` Low).
