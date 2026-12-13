# Phase 4 Slice 5 — Independent Security Gate Review (`security-auditor`)

- **Verifier Role:** `security-auditor` (read-only independent audit; `author != verifier`)
- **Subagent Conversation ID:** `c692d3ca-ad81-4314-9939-751952e3bd55`
- **Baseline Commit:** `32d5b91` (`feat(phase4-slice4): merchant staff delegation, Base58Check L1, BIP-340 Townsquare & interactive Master-Shell v2 modals`)
- **Pre-Implementation Spec Audit (`docs/architecture/LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md`):** Round 1 `BLOCKED` (`SEC-P4S5-01`..`10`) -> Round 2 **`PASS`** (`0` Critical/High/Medium).
- **Code Audit Round 1 Verdict:** `BLOCKED` (`SEC-P4S5-CODE-01`..`03` [High], `SEC-P4S5-CODE-04`..`06` [Medium], `SEC-P4S5-CODE-07` [Low]).
- **Code Audit Round 2 Final Exit Status:** **`PASS_WITH_CONDITIONS`** *(Blocking Security Veto **LIFTED** — all 3 High, 2 Slice-5 Medium, and all 5 Low findings verified CLOSED; 1 forward-tracked Slice 6 / Phase 5 pre-live-network condition `SEC-P4S5-CODE-06` retained).*

---

## 1. Round 2 Closure Verification (`SEC-P4S5-CODE-01`..`07`)

| Finding | Severity | Round 2 Status | Direct `file:line` Verification |
|---|---|---|---|
| **`SEC-P4S5-CODE-01`** | **High** | **CLOSED** | `services/relay-server/src/main.rs:135-140` serves `app.into_make_service_with_connect_info::<SocketAddr>()`. `services/relay-server/src/ws_transport/mod.rs:3365-3388` restricts `X-Forwarded-For` trust strictly to loopback peers (`addr.ip().is_loopback()`) and extracts the **rightmost** header + **rightmost** hop (`next_back()` + `rsplit(',').next()`). Proven in `tests/neg_suites/tests/neg_15_handles_profiles_and_zaps.rs:1465-1589` (loopback rightmost-XFF `429` with `1` limiter entry + live `TcpListener` `ConnectInfo` test). |
| **`SEC-P4S5-CODE-02`** | **High** | **CLOSED** | `apps/client_flutter/lib/application/app_runtime_facade.dart:233-258` (`resolveVerifiedLinkedProfile`) enforces all 4 bidirectional reciprocity checks (`linked != null`, `linked.pubkey != profile.pubkey`, `linked.isShopProfile != profile.isShopProfile`, reciprocal back-link match), consumed exclusively by `public_profile_sheet.dart:115-116`. Proven in `slice5_profiles_communities_dms_test.dart:578-707`. |
| **`SEC-P4S5-CODE-03`** | **High** | **CLOSED** | `crates/app-runtime/src/security/mod.rs:164-467` makes `ProfileSlot::Shop` fail closed (`KeystoreUnavailable` / `LockedUnbacked`) whenever `shop_vault` is `None` (zero Personal vault/PIN/`nsec` fallback). `crates/app-runtime/src/lib.rs:204-207, 812-827, 885-888, 1453-1671` adds `UnlockShopSpendPin`, stops `complete_backup_quiz` from promoting `shop_wallet`, enforces Shop Spend PIN on active Shop handle renames & BYO, and rejects cross-slot link misuse (`ProfileMetadataInvalid`). `ffi_cabi.rs:390-563` adds `catch_unwind` + zeroizing `pca_runtime_provision_shop`, `pca_runtime_get_shop_backup_words_json`, `pca_runtime_complete_shop_backup_quiz` (`8/8` required prod symbols present + `0` test-harness symbols). Wired in `rust_ffi_runtime_facade.dart` & `profiles_settings_sheet.dart`; proven in `runtime_parity_tests.rs:1546-1880` & `rust_ffi_parity_test.dart:1188-1325`. |
| **`SEC-P4S5-CODE-04`** | **Medium** | **CLOSED** | `services/relay-server/src/ws_transport/mod.rs:3149-3359, 3675-3950`: rejects `active -> reserved_pending_backup` downgrade (`409 HANDLE_FORMAT_INVALID`), replaces all fail-open SQL `.ok().flatten()` / `.unwrap_or_default()` swallows with rollback + `RELAY_UNREACHABLE` / `OK: false`, lowercases `lud16` in `handle_replaceable_kind0`, rejects non-null `meta.lud16` matching a `reserved_pending_backup` handle (`WALLET_BACKUP_REQUIRED`), and only bumps `payout_target_updated_at_unix` when `pinned_payout_target` changes. |
| **`SEC-P4S5-CODE-05`** | **Medium** | **CLOSED** | `crates/adapter-admission/src/lib.rs:39-73, 245-261, 316-345` restricts `register_seeded_invite_code` strictly to RFC 2606 `.example` hosts + `MAX_ACTIVE_INVITES`, gates `issue_invite_code` on Steward/Owner once roster is populated; `crates/app-runtime/src/lib.rs:790-810` enforces `guard_native_loaded_vault` + `guard_vault_owner_pubkey` on `issue_community_invite`. |
| **`SEC-P4S5-CODE-07`** | **Low** | **CLOSED** | Cold-cache safe normalized-host `_canonicalWssHost` private-relay guard (`rust_ffi_runtime_facade.dart:2351-2431`); `_contentDelegate.lockAndWipeWebSession()` + `_provisionedShopPubkey = null` in both `dispose()` & `lockAndWipeWebSession()`; strict ASCII `lud16` regex + HTML/BiDi/zero-width/control ban (`wallet_contacts_sheet.dart:82-130`); `enforce_zero_gps_on_event(&seal_ev, trace_id)?` in `submit_confidential_report_inner`; `sovereign_export.rs:665-703` asserts imported `kind: 9735` embedded `9734` `relays` tag matches `bundle.payload.canonical_wss_url`. |

---

## 2. Core Controls Verified Clean
- **7-Point `NIP-57` `kind: 9735` & Channel-Scope Inheritance (`SEC-P4S5-01`..`02`):** `effective_channel_scope` threaded cleanly through `REQ` `SELECT`, `live_revocation.rs` (`send_backfill_frame_if_alive`, unified-lock `broadcast_authorized_event`), and `sovereign_export.rs`; positive allowlist `ZAPPABLE_COMMUNITY_KINDS`; tri-party `can_read_channel`; isolated config-only `WsPeerKind::ModeAZapPublisher` (`0` `REQ`, `kind != 9735` blocked); single 2-element `["relays", canonical_wss_url]` + full `tag.iter().skip(1)` scan; server-pinned `authoritative_lnurl_nostr_pubkey`; BOLT11 Bech32 checksum/case/single `p`/`h`/optional `preimage` verification; `zap_receipt_payments` PK deduplication.
- **Zero-Enumeration Discovery & Handle Hygiene:** `GET /.well-known/nostr.json` (`expose_public_nip05` default `false`, uniform `200 {"names":{}}`), `GET /.well-known/lnurlp/{handle}` (`404` while reserved/banned), single-use `NIP-98` `PUT /api/v1/handles/{slot}` bound strictly to `state.relay_https_origin` (NOT Blossom), SQLite/Postgres `0002` parity with `idx_released_cooldowns_confusable`.
- **R3.3 Redaction, Admission & Flutter `DAG-03`:** `"address_rail_mode"` safe in `core-redaction` + full forbidden key/value coverage (`9734`/`9735`/`inv_`/`xfer_`/`/.well-known/lnurlp/`/`/.well-known/nostr.json?name=`); `adapter-admission` 128-bit CSPRNG `inv_<32hex>`, `5/900s` throttle, uniform `AdmissionInviteInvalid`; `0` `dart:ffi` or `lib/core/security/**` in `lib/presentation/**`; `NIP-04` banned; double-ephemeral `0`-reporter-pubkey reports; `0` new external crates or pub packages.

---

## 3. Forward-Tracked Condition (Pre-Live-Network Gate — Slice 6 / Phase 5)
- **`SEC-P4S5-CODE-06` [Medium — Tracked for Slice 6 / Phase 5]:** Because Slice 5 runs 100% offline with zero live LNURL HTTPS network client, there is no active SSRF or unverified real-sats spend path in Slice 5. Before enabling live-network LNURL/Spark SDK operations, wire and independently audit: (a) `RuntimeCommand::SendNip57Zap` (Decision A2 + Spend PIN + `kind: 9734` + Spark debit), (b) customer-side persistent `last_seen_target` (`LocalPersistencePort`) 72h anti-swap check in `ExecuteSendPayment`, (c) Tier-1 SSRF-pinned HTTPS client (`max_redirects=0`, post-DNS global-unicast `SocketAddr` pinning, `<=32 KiB`, `<=5s`), and (d) `services/relay-server/src/main.rs` env parsing for `lnurl_profile`.

---

## 4. Final Gate Verdict
- **Exit Status:** **`PASS_WITH_CONDITIONS`** (Blocking Security Veto **LIFTED**; cleared for Phase 4 Slice 5 commit).
