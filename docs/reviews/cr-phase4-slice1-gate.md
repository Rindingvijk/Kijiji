# Phase 4 Slice 1 — Independent Code Review Gate Sign-Off

- **Verifier Role:** `code-reviewer` (`author != verifier`, strictly read-only audit)
- **Date:** `2026-12-10`
- **Verdict:** **`PASS`** (`0` High, `0` Medium, `0` Low open findings)

## Verified Closed Findings (`CR-P4S1-01`..`CR-P4S1-12`)
- **`CR-P4S1-01` [HIGH -> CLOSED]:** Atomic SQLite transactions with full error propagation across `blossom_delete_handler`, `run_class_b2_hard_ttl_gc`, and `denylist_and_purge_blob` (`0` swallowed SQL errors).
- **`CR-P4S1-02` [HIGH -> CLOSED]:** Fail-closed `is_strict_quarantine()` (`true`), fail-closed `is_blob_denylisted_fail_closed` (`503`), and unified single-lock `LiveSubscriptionRegistry` eliminating stale full-table cache refresh.
- **`CR-P4S1-03` [HIGH -> CLOSED]:** Exact canonical `blossom_url + expected_path` origin + body SHA-256 + 120s single-use replay binding on Blossom `NIP-98`/`BUD-11` auth.
- **`CR-P4S1-04` [HIGH -> CLOSED]:** `NIP-40` `expiration_unix` parsed, indexed (`idx_nostr_events_expiration`), enforced on ingest/`REQ`/export; `REQ` queries newest non-expired rows (`ORDER BY created_at DESC`), honors `kinds`/`authors`/`ids`/`since`/`until`/`limit`/scopes, and fails closed on DB error.
- **`CR-P4S1-05` [HIGH -> CLOSED]:** Canonical 91-byte NIP-49 (`Bech32`, 1-byte `aad`, Unicode NFKC), `bip39/zeroize`, and `Zeroizing<T>` across all secret/entropy/passphrase/key buffers.
- **`CR-P4S1-06` [HIGH -> CLOSED]:** All silent `.unwrap_or(0)` / `"[]"` removed in `sovereign_export.rs`; exact `size_bytes == raw_bytes.len()` check; denylist excluded on export and purged on import.
- **`CR-P4S1-07` [MEDIUM -> CLOSED]:** Ephemeral `kind:1059` (`NIP-59` gift wrap) supported and read-isolated to single `p == caller_pubkey`.
- **`CR-P4S1-08` [MEDIUM -> CLOSED]:** Per-connection `SqliteConnectOptions` (`WAL`, `NORMAL`, `foreign_keys`, `5s busy_timeout`), Axum `DefaultBodyLimit::max(MEDIA_PDF_MAX_BYTES)` + per-MIME caps, `409 Conflict` duplicate SHA, canonical `ErrorCode` responses.
- **`CR-P4S1-09` [MEDIUM -> CLOSED]:** Production `main.rs` fails closed on missing/`:memory:` `PCA_DATABASE_URL` or invalid `PCA_BIND_ADDR` with redacted JSON on stderr; `owner_pubkey_hex64` auto-bootstrapped on empty DB.
- **`CR-P4S1-10` [MEDIUM -> CLOSED]:** `trace_id` propagated via `*_with_trace`, zeroizing `WalletMnemonicWords` return, poisoned-lock-safe `lock_and_wipe_session`, pre-sign Scope Firewall, `Arc<dyn ClockPort>` in `AppRuntime`, exact Dart `WebAuthMode` parity.
- **`CR-P4S1-11` [MEDIUM -> CLOSED]:** Single `tokio-tungstenite v0.29.0` + `tungstenite v0.29.0` in `Cargo.lock` (duplicate `0.26.2` removed).
- **`CR-P4S1-12` [LOW -> CLOSED]:** DB `CHECK` constraints, canonical lowercase hex, `scrypt` PIN KDF, `BUD-11` Class B-2 `DELETE`, `adapter-push-allowlist` IPv6 zone-ID/unbracketed/RFC 5737 guards, expanded 15-method `DAG-01` `clippy.toml`, updated `Cargo.toml` header & `.agents/hooks/guard.test.mjs`.

## Informational Slice 2+ Housekeeping Notes (Zero Blockers)
- Sync `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md` Tier-1 doc table to list `**/clippy.toml` and `.agents/hooks/**` explicitly (already actively enforced in `.agents/hooks/guard.mjs`).
- Push SQL `WHERE` filter predicates into `EventStorePort`, add a max-entry cap to `blossom_auth_replay`, and wire `cargo deny check` into `justfile`.
