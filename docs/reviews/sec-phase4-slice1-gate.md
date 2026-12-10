# Phase 4 Slice 1 — Independent Security Audit Gate Sign-Off

- **Verifier Role:** `security-auditor` (`author != verifier`, read-only audit + independent re-verification)
- **Date:** `2026-12-10`
- **Verdict:** **`PASS_WITH_CONDITIONS`** (`0` Critical, `0` High — Phase 4 Slice 1 CLEARED)
- **Audited Scope:** `crates/core-custody/**`, `crates/app-runtime/**`, `crates/core-protocol-engine/src/{channel_acl,nip42}.rs`, `crates/adapter-push-allowlist/src/lib.rs`, `migrations/relay_sqlite/0001_initial_schema.sql`, `services/relay-server/**`, `.agents/hooks/**`, `Cargo.toml`, `deny.toml`, `justfile`, `crates/*/clippy.toml`.

## Verified Closed Findings (`SEC-P4S1-01`..`SEC-P4S1-13`)

| ID | Prior Severity | Status | Key Verification |
|---|---|---|---|
| `SEC-P4S1-01` | CRITICAL | `CLOSED` | Exact canonical `blossom_url + expected_path` NIP-98/BUD-11 origin binding, single `method`/`u` tag, `PUT` body SHA-256 binding, lowercase 64-hex `{sha256}`, 120s single-use `event.id` replay cache (`ws_transport/mod.rs:1577-1673`). |
| `SEC-P4S1-02` | CRITICAL | `CLOSED` | Steward-only `kind:39000..=39003` & `kind:13534`, Educator/Steward `kind:8`/`30009` (`channel_acl.rs:163-195`); live relay `validate_nip99_marketplace_event` with DB Owner-pinned `payout_target` & Decision A5 counters + `NIP-40` expiration (`ws_transport/mod.rs:449-512, 1364-1470`). |
| `SEC-P4S1-03` | CRITICAL | `CLOSED` | `Option<(unlocked_at, expires_at)>` Spend PIN session immune to negative clocks, backward drift, and `i64::MAX` overflow; wrong PIN wipes active session; `Arc<dyn ClockPort>` injected inside `AppRuntime` (`core-custody/src/lib.rs:517-587`, `app-runtime/src/lib.rs:18-58`). |
| `SEC-P4S1-04` | HIGH | `CLOSED` | `can_read_event_for_pubkey` isolates `kind:1059` reads strictly to single-`p`-tag matching `caller_pubkey`; ephemeral `ev.pubkey != authed_pk` required on `kind:1059` publish (`channel_acl.rs:143-157`, `ws_transport/mod.rs:1323-1338`). |
| `SEC-P4S1-05` | HIGH | `CLOSED` | Single unified `Mutex<RegistryInner>` in `live_revocation.rs` holding `member_acls` + active subscriptions + monotonic `sub_gen` tokens eliminates backfill/cache races on live `CLOSED`-before-`EVENT` teardown. |
| `SEC-P4S1-06` | HIGH | `CLOSED` | Raw `application/pdf` uploads unconditionally stored as `QUARANTINED` (fail-closed until jailed `--network=none` `services/pdf-sanitizer-worker` flattening lands in Slice 2; `0` `lopdf` deps in `relay-server`). |
| `SEC-P4S1-07` | HIGH | `CLOSED` | Class A upload restricted to Educator/Owner/BoardAdmin; `409 Conflict` on SHA collision; uniform `401` on unauthenticated `GET` (zero existence/denylist/class oracle); `BUD-11` auth required before DB lookup on all `DELETE` classes while preserving zero pubkey correlation on Class B-2. |
| `SEC-P4S1-08` | HIGH | `CLOSED` | Canonical 91-byte NIP-49 (`Bech32`, NFKC, `key_security` AAD), `bip39/zeroize` + `Zeroizing<T>`, PIN-gated seed/card export once `Active`, production `log_n` `16..=18` (`test-fast-kdf` dev-only), decrypt cap `<= 18`. |
| `SEC-P4S1-09`..`13` | MEDIUM/LOW | `CLOSED` | Bounded WS channel (`64`), `64 KiB` max frame, `100` unauth socket cap, `20` subs/conn, single-failure `AUTH` close, RAII `WsConnectionGuard`, `DefaultBodyLimit` + `MEDIA_*`/`HOMEWORK_*` quotas, strict Sovereign Export manifest/denylist/target-purge + lowercase tombstones, `scrypt` PIN KDF, fail-closed `main.rs`, distinct `blossom_host != wss_host` preflight, IPv6 zone-ID & RFC 5737 push SSRF blocks, expanded 15-method `DAG-01` `clippy.toml`. |

## Non-Blocking Slice 2 Carry-Forward Conditions
- **`SEC-P4S1-FU1` [MEDIUM]:** Assert `ev.first_tag_value("shop") == Some(delegated_shop_pubkey.as_str())` for delegated `ShopManager` `NIP-99` listings during Slice 2 Marketplace/POS wiring.
- **`SEC-P4S1-FU2` [LOW]:** Move RAII `UnauthSlotGuard` into `accept_ws_upgrade` `on_upgrade` closure + `15s` pre-AUTH idle timeout; verify member ACL before populating `blossom_auth_replay`; check `locked_until == i64::MAX || now_unix < locked_until` in `core-custody`.
- **`SEC-P4S1-FU3` [LOW]:** Deliver Slice 2 jailed `--network=none` `services/pdf-sanitizer-worker` (`lopdf`+`qpdf`), structural image EXIF stripping (`img-parts`), `Host`-header origin separation on `/blossom/*`, and `cargo deny check` + `SQLX_OFFLINE=true` in `justfile`.
