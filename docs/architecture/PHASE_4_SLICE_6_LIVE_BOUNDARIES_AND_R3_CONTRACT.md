# Phase 4 Slice 6 — Live Boundaries, Security Closures & R3 Readiness Contract

- **Document ID:** `ARCH-P4S6-001`
- **Status:** Amended (`SEC-P4S6-SPEC-01`..`SEC-P4S6-SPEC-11` Closed) — Ready for `security-auditor` Re-Verification & Human Operator Tier-1 HITL Sign-Off
- **Phase:** Phase 4 — Slice 6 (Final Phase 4 Technical Closure prior to Phase 4 → Phase 5 Exit Gate)
- **Author Role:** `architect`
- **Governing ADRs:**
  - `ADR-0001` (`Superseded` by `ADR-0002`–`ADR-0005`)
  - `docs/adr/ADR-0002-client-platform-and-shared-core.md` (`Accepted`)
  - `docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md` (`Accepted`)
  - `docs/adr/ADR-0004-community-relay-and-blossom-stack.md` (`Accepted`)
  - `docs/adr/ADR-0005-supporting-services-push-scanning-and-cicd.md` (`Accepted`)
- **Primary Architecture & Review Inputs:**
  - `docs/reviews/sec-phase4-slice5-gate.md` (`SEC-P4S5-CODE-06` items `(a)`–`(d)`)
  - `docs/reviews/cr-phase4-slice5-gate.md` (`CR-P4S5-09`)
  - `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md` (CI/CD, 17-symbol cross-platform FFI audit, Synthetic R3 Dry-Run)
  - `docs/architecture/LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md`
  - `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`
  - `docs/AUTOMATED_BUGFIX_PREREQUISITES.md` (R3 Pillars R3.1–R3.8)
  - `docs/planning/PHASE_3_GATE_CHECKLIST.md` (`SEC-P3-05`, `CR-P3-07`)

---

## 0. Executive Summary & Architectural Invariants

Phase 4 Slice 6 closes every remaining architectural, security, migration-parity, CI/CD, and live-transport seam prerequisite before the **Phase 4 → Phase 5 Exit Gate**:

| Closure ID | Scope | Target Bounded Contexts | Default Offline Crates / Packages Added |
| :--- | :--- | :--- | :--- |
| **`SEC-P4S5-CODE-06 (a)`** | `RuntimeCommand::SendNip57Zap` + Flutter `AppRuntimeFacade` / `RustFfiRuntimeFacade` / UI Profile & Post zap wiring | `BC-01`, `BC-03`, `BC-04`, `BC-08` | `0` Rust crates / `0` Dart pub packages |
| **`SEC-P4S5-CODE-06 (b)`** | Customer-side persistent `last_seen_target` 72h anti-swap check with target-bound single-use `confirmed_target_sha256` (`LocalPersistencePort` + `ExecuteSendPayment` & `SendNip57Zap`) | `BC-03`, `BC-04`, `BC-05`, `BC-08` | `0` Rust crates / `0` Dart pub packages |
| **`SEC-P4S5-CODE-06 (c)`** | Tier-1 SSRF-pinned HTTPS LNURL client (`LnurlHttpClientPort` + `PinnedLnurlHttpsClient`) + opt-in live-network Cargo feature gates | `BC-03`, `BC-04`, `BC-08` | `0` default Rust crates (`tokio` + `hyper 1.13` + `http-body-util 0.1.5` already in `Cargo.lock`) |
| **`SEC-P4S5-CODE-06 (d)`** | `services/relay-server/src/main.rs` & `startup_preflight.rs` fail-closed `PCA_LNURL_*` env parsing & config-driven `minSendable`/`maxSendable` | `BC-04`, `BC-09` | `0` Rust crates |
| **`CR-P4S5-09`** | Complete PostgreSQL `migrations/relay_postgres/0001_initial_schema.sql` verbatim parity with SQLite `0001` | `BC-04`, `BC-07`, `BC-09` | `0` Rust crates |
| **Finetune R1 Condition** | Pre-live authenticated 2nd-screen POS read-only session channel (`POST`/`GET`/`settle`/`DELETE /api/v1/pos-display/sessions`) replacing URL-query `inv=` params + R3.3 Class 7 redaction | `BC-03`, `BC-04`, `BC-08` | `0` Rust crates / `0` Dart pub packages |
| **Ops / R3 CI Closure** | Portable `.github/workflows/ci.yml`, upgraded `justfile`, and `scripts/**` (cross-platform PE/ELF/Mach-O 17-export audit, governance & Web SRI/CSP gates per `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md`) | `BC-08`, `BC-09` | `0` Rust crates / `0` npm packages / `0` Dart pub packages |

### Non-Negotiable Architecture & Stack Invariants
1. **Zero Unapproved Crates & `deny.toml` Compliance:** `deny.toml:27` explicitly bans `reqwest`. Slice 6 MUST **never** add `reqwest`. Default workspace builds (`just verify-r3-gate` running `cargo test --workspace --offline`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `flutter test --no-pub`) MUST remain **100% offline-deterministic with `0` new crates in `Cargo.lock`, `0` npm packages, and `0` new packages in `apps/client_flutter/pubspec.yaml`**.
2. **Zero C-ABI Surface Bloat (17 Live Production Exports Locked — `SEC-P4S6-SPEC-07`):** `SendNip57Zap` and the extended `ExecuteSendPayment` fields dispatch over the existing JSON command channel (`pca_runtime_dispatch_json`). The C-ABI surface adds **0 new exports** in Slice 6 and stays strictly locked at its audited **17 live production `pca_runtime_*` symbols** (and **0** `test-ffi-harness` symbols in default builds), verified via genuine PE32+/ELF/Mach-O export-table parsing (`scripts/check_prod_ffi_exports.mjs` per `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md` §2.2).
3. **Strict Module DAG (`DAG-01`–`DAG-04`):**
   - `core-types` → zero workspace deps.
   - `core-ports` → `core-types` only.
   - `core-protocol-engine` → `core-types`, `core-ports`, `core-redaction` only (zero I/O, zero `std::time::SystemTime`, zero `tokio`).
   - `adapter-wallet-spark` → `core-types`, `core-ports`, `core-protocol-engine`, `core-custody`, `tokio`, `hyper`, `hyper-util`, `http`, `http-body-util`, `bytes`, `url` (no `reqwest`, no cycle with `app-runtime`).
   - `apps/client_flutter/lib/presentation/**` (Tier 3) → ZERO `dart:ffi`, ZERO `dart:io`, ZERO `dart:js_interop`, ZERO `lib/core/security/**` imports.
4. **Separation of Keys, Wallets & Surfaces (`SEC-P4S6-SPEC-02`):** Web (`is_web_surface == true`) remains strictly read-only/non-custodial (`KeystoreUnavailable` on wallet commands; RAM-only session state). `ProfileSlot::Personal` and `ProfileSlot::Shop` enforce independent vaults (`vault` vs. `shop_vault`), independent Spark wallets (`wallet` vs. `shop_wallet` via `self.wallet_for_slot(slot)`), and independent Spend PIN sessions (`guard_slot_spend_pin`) with zero silent fallback.
5. **Single Canonical Error & Redaction Taxonomy:** Reuse canonical `ErrorCode::WalletPayoutTargetRecentlyChanged` (`crates/core-types/src/error.rs:50,169`), add strictly one new wallet SSRF code `ErrorCode::WalletLnurlSsrfBlocked` (`"WALLET_LNURL_SSRF_BLOCKED"`), and extend `core-redaction` R3.3 Class 7 (`REDACTED_TOKEN = "<REDACTED_R3_3>"`) to scrub `pos_<16+hex>` display session tokens and forbidden POS display keys (`SEC-P4S6-SPEC-10`).

### End-to-End Slice 6 Boundary Diagram

```mermaid
flowchart LR
    subgraph ClientShell["Flutter Shell (Tier 3 UI + Tier 2 Facade)"]
        UI["Townsquare / Profile / BitcoinAmountSheet"]
        POS2["CustomerPosDisplayScreen (?pos_display=pos_xxx)"]
        Facade["AppRuntimeFacade / RustFfiRuntimeFacade"]
        PosClient["PosDisplaySessionClient (Tier 2 Read-Only GET)"]
        UI --> Facade
        POS2 --> PosClient
    end

    subgraph RustCore["Rust FFI Core (Tier 1)"]
        RT["AppRuntime::execute_command (pca_runtime_dispatch_json)"]
        Sec["RuntimeSecurityBoundary (Decision A2 + guard_slot_spend_pin + sign_and_validate_egress_event_for_slot)"]
        PinStore["LocalPersistencePort (ns: merchant_payout_pins, sha256 only)"]
        Engine["core-protocol-engine (nip57 + scope_firewall + ssrf + commerce)"]
        Wallet["adapter-wallet-spark (wallet_for_slot + PinnedLnurlHttpsClient)"]
        RT --> Sec
        RT --> PinStore
        RT --> Engine
        RT --> Wallet
    end

    subgraph Relay["Community Relay Server (Axum + SQLx)"]
        Preflight["startup_preflight + parse_lnurl_env_config (Fail-Closed)"]
        LnurlEp["GET /.well-known/lnurlp/{handle}"]
        PosEp["POST/GET/settle/DELETE /api/v1/pos-display/sessions (RAM-only)"]
        PgMig["migrations/relay_postgres/0001 + 0002 (Full 9-Table Parity)"]
        Preflight --> LnurlEp
        Preflight --> PosEp
        Preflight --> PgMig
    end

    Facade -->|"JSON Command (17-export C-ABI, 0 new exports)"| RT
    Wallet -->|"HTTPS-only, 0 redirects, IP-pinned SocketAddr + SNI, <=32KiB, <=5s"| LnurlEp
    PosClient -->|"Same-Origin GET /api/v1/pos-display/sessions/{token} (no-store)"| PosEp
```

---

## 1. `SEC-P4S5-CODE-06` (a) — `RuntimeCommand::SendNip57Zap` & Flutter Facade Wiring

### 1.1 Exact Rust Command Contract (`crates/app-runtime/src/lib.rs`)

Implement `Default` for canonical `core_types::ProfileSlot` (`crates/core-types/src/models.rs:368-371`) returning `ProfileSlot::Personal` (`SEC-P4S6-SPEC-02`), and extend `RuntimeCommand` with `SendNip57Zap` (serde wire tag `"command": "send_nip57_zap"`):

```rust
/// Signed NIP-57 Zap execution (`SEC-P4S5-CODE-06` (a), `LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §5).
/// Enforces Decision A2 (`WalletBackupState::Active`), slot-isolated Spend PIN (`guard_slot_spend_pin`),
/// slot-isolated signing (`sign_and_validate_egress_event_for_slot`) and wallet debit (`wallet_for_slot`),
/// target-bound single-use 72h anti-swap check, Dual-Scope Firewall (`origin_scope` -> `scope`),
/// pre-HTTP 120s duplicate-payment guard, and SSRF-pinned LNURL-pay invoice verification.
SendNip57Zap {
    idempotency_key: String,
    #[serde(default)]
    slot: ProfileSlot,
    recipient_pubkey: String,
    recipient_lud16: String,
    amount_sats: u64,
    #[serde(deserialize_with = "deserialize_relay_scope_compat")]
    scope: RelayScope,
    #[serde(default, deserialize_with = "deserialize_opt_relay_scope_compat")]
    origin_scope: Option<RelayScope>,
    #[serde(default)]
    target_event_id: Option<String>,
    #[serde(default)]
    target_address: Option<String>,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    is_restricted_channel: bool,
    #[serde(default)]
    public_relays: Vec<String>,
    #[serde(default)]
    confirmed_target_sha256: Option<String>,
    #[serde(default)]
    relay_payout_target_updated_at_unix: Option<i64>,
}
```

#### Mandatory Field, Redaction & Memory Hygiene Invariants (`SEC-P4S6-SPEC-02`, `SEC-P4S6-SPEC-11`)
1. **Redacted `fmt::Debug` (`SEC-P4S6-SPEC-11`):** Extend the manual `fmt::Debug` implementation on `RuntimeCommand` (`crates/app-runtime/src/lib.rs:320`) with:
   - `Self::SendNip57Zap` arm that explicitly writes `"<REDACTED_PUBKEY>"` for `recipient_pubkey`, `"<REDACTED_LUD16>"` for `recipient_lud16`, `"<REDACTED_COMMENT>"` for `comment`, and presence-only booleans (`confirmed_target_sha256.is_some()`, `target_event_id.is_some()`, `target_address.is_some()`, `public_relays.len()`) alongside `idempotency_key`, `slot`, `amount_sats`, `scope`, `origin_scope`, and `is_restricted_channel`.
   - `Self::ExecuteSendPayment` arm updated to additionally redact `merchant_pubkey` as `"<REDACTED_PUBKEY>"` (when `Some`) and `confirmed_target_sha256` as presence-only boolean (matching existing `"<REDACTED_TARGET>"` / `"<REDACTED_LABEL>"`).
2. **Unconditional Zeroization on `Ok` & `Err` (`SEC-P4S6-SPEC-11`):** In `execute_command` and `execute_send_nip57_zap`, bind and unconditionally `.zeroize()` (or wrap in `Zeroizing<String>`) **ALL** sensitive inputs and intermediates on **both** `Ok` and `Err` exit paths:
   - Inputs: `recipient_lud16`, `comment`, `confirmed_target_sha256` (when `Some`).
   - Intermediates: `lnurlp_url`, `callback_url`, `zap_request_json`, raw BOLT11 `pr`, and `spend_auth` (`Zeroizing<String>`).
3. **Zero Silent Slot Fallback (`SEC-P4S6-SPEC-02`):** `slot` uses canonical `core_types::ProfileSlot` (`Default` → `ProfileSlot::Personal`). When `slot == ProfileSlot::Shop`:
   - `guard_slot_spend_pin(ProfileSlot::Shop, trace_id)` MUST require an active Shop vault & Shop Spend PIN session (failing closed with `KeystoreUnavailable` when `shop_vault` is absent or `PinLockedCooldown` when Shop PIN is locked/expired — even while Personal Spend PIN is unlocked!).
   - Signing MUST execute strictly via `self.security.sign_and_validate_egress_event_for_slot(slot, ...)`.
   - Wallet debit MUST execute strictly via `self.wallet_for_slot(slot).execute_payment_with_label(...)` (**NEVER** hardcoding `self.wallet`!).

### 1.2 Exact Fail-Closed Execution Sequence

`AppRuntime::execute_send_nip57_zap(...)` MUST execute the following steps strictly in order; **any error aborts before any outbound network call or wallet debit**, zeroizes all intermediates, and propagates `trace_id`:

1. **Step 1 — Native Surface, Decision A2 Backup & Slot Spend PIN Gate (`SEC-P4S6-SPEC-02`):**
   - Call `self.security.guard_slot_spend_pin(slot, trace_id)?` (`crates/app-runtime/src/security/mod.rs:312-393`).
   - Enforces: `!is_web_surface` (`KeystoreUnavailable`), dedicated slot vault loaded (`vault` for `Personal`, `shop_vault` for `Shop` — `KeystoreUnavailable`), `WalletBackupState::Active` (`WalletBackupRequired`), active 300s Spend PIN session for `slot` (`PinLockedCooldown` via `ClockPort`).
2. **Step 2 — Input Bounds & Canonical Target Normalization (`SEC-P4S6-SPEC-04`):**
   - `idempotency_key`: trimmed, non-empty, `<= 128` ASCII graphic bytes (`WalletInvoiceMalformed`).
   - `amount_sats`: strictly `1..=MAX_BOLT11_AMOUNT_SATS` (`1..=100_000_000`); compute `amount_msat = amount_sats.checked_mul(1_000)` (`WalletInvoiceMalformed`).
   - `recipient_pubkey`: MUST satisfy `is_canonical_hex64(&recipient_pubkey)` (`ProfileMetadataInvalid`).
   - `recipient_lud16`: parse via unified canonicalizer (§2.1) accepting normalized lowercase `local@domain` (`LightningAddress`) OR validated `https://domain[:443]/.well-known/lnurlp/local[/]` (`LnurlHttps`), yielding `(recipient_domain, canonical_lnurlp_url, target_sha256)`:
     - `http://` scheme → fail closed with `ErrorCode::WalletPlaintextHttpLnurlBlocked`.
     - Private/non-public domain (`.localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.home`, `.onion`, `.corp`, `.intranet`), IP literal, non-443 port, `@` userinfo, Punycode `xn--`, or malformed URL → fail closed with `ErrorCode::WalletLnurlSsrfBlocked` (or `HandleFormatInvalid` for malformed `local` handle).
   - `target_event_id` (if `Some`): MUST satisfy `is_canonical_hex64` (`WalletZapReceiptInvalid`).
   - `target_address` (if `Some`): MUST pass `parse_addressable_coord` AND `is_zappable_addressable_kind` (`crates/core-protocol-engine/src/nip57.rs:36-50`) (`WalletZapReceiptInvalid`).
   - `now_unix = self.security.now_unix()` (`ClockPort` ONLY).
3. **Step 3 — Customer-Side Target-Bound 72h Anti-Swap Gate (§2) BEFORE Network or Spend (`SEC-P4S6-SPEC-04`):**
   - Call `self.verify_merchant_payout_pin_before_spend(Some(&recipient_pubkey), &classified_target, relay_payout_target_updated_at_unix, confirmed_target_sha256.as_deref(), now_unix, trace_id)?`.
   - If the recipient's payout target changed (or was updated within 72h / future-dated) and no matching unexpired single-use `confirmed_target_sha256` challenge was presented, store volatile challenge `(recipient_pubkey, target_sha256, now_unix)` (`TTL <= 120s`) and abort immediately with **`ErrorCode::WalletPayoutTargetRecentlyChanged`** (`safe_detail: "confirm_target_sha256=<64hex>"`) — ZERO HTTP call, ZERO wallet debit, ZERO pin overwrite!
   - When a valid matching `confirmed_target_sha256` is supplied, verify in constant time and atomically consume (`.remove()`) the pending challenge before proceeding.
4. **Step 4 — Scope-Enforced `kind: 9734` Construction, Privacy Firewall & `known_private_relays` Union (`SEC-P4S6-SPEC-03`, `SEC-P4S6-SPEC-08`):**
   - Acquire `self.communities.lock()` once to extract:
     - `active_comm` (including `relay_url`, `blossom_url`, `lnurl_domain`, `address_rail_mode`, and optional `authoritative_lnurl_nostr_pubkey`), AND
     - `known_private_relays: Vec<String>` populated from **BOTH `relay_url` AND `blossom_url`** across the full union **`joined ∪ catalog_by_relay`** (deduplicated) so zero community relay OR Blossom origin URLs can ever be smuggled onto `PublicInternational`!
   - Resolve `effective_origin = origin_scope.unwrap_or(scope)`.
   - Compute external LNURL determination (`SEC-P4S6-SPEC-03` — covers Mode B `BreezManagedCustomDomain` and Mode C `SharedFallbackDomain` even when `recipient_domain == active_comm.lnurl_domain`!):
     ```rust
     let is_external_lnurl = active_comm.address_rail_mode
         != CommunityLnurlMode::SelfHostedCommunityLnurl
         || recipient_domain != active_comm.lnurl_domain;
     ```
   - Determine sanitized `effective_comment`:
     - Whenever `scope == RelayScope::LocalCommunity && is_restricted_channel && is_external_lnurl`, **force `effective_comment = String::new()`** (zero private maternal/board/cohort context ever leaves device to Breez/fallback/external LNURL servers, per `LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md` §2.1 & §5.2!).
     - Validate `effective_comment` length `<= MAX_ZAP_COMMENT_CHARS` (`140` chars), zero raw HTML `<`/`>`, zero BiDi/control chars, zero GPS strings.
   - Build `tags: Vec<Vec<String>>` and unsigned candidate `NostrEventEnvelope { kind: KIND_ZAP_REQUEST (9734), created_at: now_unix, content: effective_comment, tags, ... }`:
     - **If `scope == RelayScope::LocalCommunity`:**
       - `["-"]` (mandatory NIP-70 protected marker).
       - Fail closed with `ErrorCode::RelayScopeLeakBlocked` if caller passed non-empty `public_relays` on `LocalCommunity`.
       - `["relays", active_comm.relay_url]` (strictly 2-element tag, single canonical `wss://` community relay).
       - `["amount", amount_msat.to_string()]`, `["p", recipient_pubkey]`, optional `["e", target_event_id]`, optional `["a", target_address]`.
       - STRICTLY FORBIDDEN tags: `h`, `d`, `cohort`, or any second relay entry.
       - Run **all three** pure engine validators (using exact live 5-arg signatures!):
         1. `validate_local_zap_request_9734(&candidate, &active_comm.relay_url, is_restricted_channel, is_external_lnurl, trace_id)?` (`crates/core-protocol-engine/src/nip57.rs:433-439`)
         2. `validate_outbound_scope(&candidate, effective_origin, RelayScope::LocalCommunity, &known_private_relay_refs, trace_id)?` (`crates/core-protocol-engine/src/scope_firewall.rs:29-35`)
         3. `enforce_zero_gps_on_event(&candidate, trace_id)?`
     - **If `scope == RelayScope::PublicInternational`:**
       - NO `["-"]` tag; NO `h`, `d`, `cohort` tags.
       - `["relays", ...validated_public_relays]` (requires `1..=8` valid public-FQDN `wss://` relays — zero IP literals, zero private/local domains, zero match against `known_private_relays`).
       - `["amount", amount_msat.to_string()]`, `["p", recipient_pubkey]`, optional `["e", ...]`, optional `["a", ...]`.
       - Run **all three** pure engine validators:
         1. NEW pure validator `validate_public_zap_request_9734(&candidate, &known_private_relay_refs, trace_id)?` (`crates/core-protocol-engine/src/nip57.rs`) which explicitly rejects:
            - Any `["-"]` tag (`tag.first() == Some("-")`)
            - Any `h`, `d`, or `cohort` tag
            - Missing/duplicate `relays` tags, `0` or `> 8` relays, any non-`wss://` relay, any non-public FQDN or IP-literal `wss://` relay (validated via `canonicalize_wss_relay_url` + `ssrf::is_valid_public_fqdn`)
            - Any smuggled private community relay or Blossom URL inside `relays`, any other tag (`tag.iter().skip(1)`), or `event.content`
            - Invalid `p`/`e`/`a`/`P`/`amount` cardinalities or comment HTML/BiDi/control-char/Zero-GPS violations (`<= 140` chars).
         2. `validate_outbound_scope(&candidate, effective_origin, RelayScope::PublicInternational, &known_private_relay_refs, trace_id)?` (immediately rejects `effective_origin == RelayScope::LocalCommunity` with `ErrorCode::RelayScopeLeakBlocked` so a `LocalCommunity`-originating post or profile can NEVER be zapped onto `PublicInternational`!)
         3. `enforce_zero_gps_on_event(&candidate, trace_id)?`
5. **Step 5 — Slot-Isolated BIP-340 Schnorr Signing (`kind: 9734`) & Pre-HTTP 120s Duplicate Guard (`SEC-P4S6-SPEC-02`, `SEC-P4S6-SPEC-08`):**
   - Sign strictly via **`self.security.sign_and_validate_egress_event_for_slot(slot, effective_origin, scope, &known_private_relay_refs, KIND_ZAP_REQUEST, tags, effective_comment.clone(), self.entropy.as_ref(), trace_id)?`** (`crates/app-runtime/src/security/mod.rs:399-467`), which enforces `shop_vault` vs `vault` isolation, re-runs `validate_outbound_scope` + `enforce_zero_gps_on_event`, and signs with fresh 32-byte `aux_rand` from `self.entropy` (`EntropyPort`).
   - Self-verify signed `zap_request_event` via `core_custody::verify_nostr_event_signature` before serialization.
   - Serialize canonical JSON into `zap_request_json: Zeroizing<String>` and compute `zap_request_sha256_hex = sha256_hex(zap_request_json.as_bytes())`.
   - **Pre-HTTP 120s Duplicate-Payment Guard (`SEC-P4S6-SPEC-08` — runs BEFORE Step 6 outbound HTTP!):**
     - Acquire bounded volatile `self.recent_zap_attempts` mutex; prune entries where `now_unix.saturating_sub(entry.timestamp_unix) >= PAYMENT_DUPLICATE_WINDOW_SECONDS as i64` (`120s`, strictly via `ClockPort`).
     - Reject immediately with `ErrorCode::WalletDuplicatePaymentGuard` if any remaining unexpired entry matches **`idempotency_key`** OR **`(slot, recipient_pubkey, target_event_id, target_address, amount_sats)`** — preventing rapid double-taps from triggering redundant outbound LNURL HTTP calls OR double-spending across fresh LNURL invoices!
     - Insert an in-flight guard record before Step 6; remove it ONLY if Step 6 fails deterministically before reaching Step 7 wallet debit (retaining it for the full 120s window once wallet debit is invoked or returns `Settled`/`PendingVerification`). All `recent_zap_attempts` entries are cleared and zeroized inside `wipe_all_volatile_state()`.
6. **Step 6 — SSRF-Pinned LNURL-Pay Resolution & BOLT11 Cryptographic Verification (§3, `SEC-P4S6-SPEC-08`):**
   - **6a (Metadata Fetch):** Call `fetch_lnurl_pay_metadata(self.lnurl_client.as_ref(), &lnurlp_url, trace_id)?`:
     - Validates HTTP `200 OK`, `Content-Type: application/json*`, `<= 32 KiB`, `0` redirects, `<= 5s`, pinned global-unicast IP + SNI:
       - `tag == "payRequest"`
       - `allowsNostr == true`
       - `nostrPubkey` is canonical 64 lowercase hex (`is_canonical_hex64`)
       - **Anti-Self-Sign Check:** REJECT **`metadata.nostrPubkey == recipient_pubkey`** (`ErrorCode::WalletZapReceiptInvalid`) — defeats recipient self-signed fake zap receipts!
       - **Authoritative NIP-11 Pinning:** Whenever `active_comm.authoritative_lnurl_nostr_pubkey` is `Some(ref expected_pk)` AND (`recipient_domain == active_comm.lnurl_domain` || `recipient_domain == DEFAULT_FALLBACK_LNURL_DOMAIN`), assert **`metadata.nostrPubkey == *expected_pk`** (`ErrorCode::WalletZapReceiptInvalid` on mismatch!).
       - **`commentAllowed` Check:** Whenever `!effective_comment.is_empty()`, require `metadata.commentAllowed` to be `Some(max_chars)` with `effective_comment.chars().count() <= max_chars as usize` (fail closed with `ErrorCode::WalletInvoiceMalformed` if absent, `0`, or exceeded!).
       - `minSendable <= amount_msat <= maxSendable` (where `minSendable >= 1_000`)
       - `callback` passes `validate_lnurl_https_url` (`https://`, port 443, public FQDN)
       - **Zero Attacker String Echo:** If the LNURL server returns `{"status":"ERROR","reason":"<attacker string>"}`, **NEVER** echo `reason` into `DomainError.safe_detail`, logs, or UI error text — emit only a fixed static safe detail string!
   - **6b (Callback Invoice Fetch):** Build `callback_url: Zeroizing<String>` appending `amount=<amount_msat>&nostr=<percent_encode(zap_request_json)>` (using `&` if callback already contains `?`, else `?`, via already-locked `form_urlencoded`/`percent-encoding`). Call `fetch_lnurl_callback_invoice(self.lnurl_client.as_ref(), &callback_url, trace_id)?` returning `pr: Zeroizing<String>` (again never echoing attacker `reason` strings!).
   - **6c (BOLT11 Binding Verification):** Parse `pr` via `parse_bolt11_for_nip57(&pr, trace_id)?` (`crates/core-protocol-engine/src/nip57.rs:227-350`):
     - Assert **`parsed.amount_msat == Some(amount_msat)`** (`ErrorCode::WalletPaymentTargetMismatch` — rejects amountless `None` invoices and amount tampering!).
     - Assert **`parsed.description_hash_hex == zap_request_sha256_hex`** (`ErrorCode::WalletPaymentTargetMismatch` — cryptographically binds invoice to exact signed `kind: 9734`!).
     - Assert **`!parsed.is_expired_at(now_unix)`** (`ErrorCode::WalletInvoiceExpired` via live `ParsedBolt11ForNip57::is_expired_at` & `ClockPort`!).
7. **Step 7 — Slot-Isolated Spark Wallet Debit (`SEC-P4S6-SPEC-02`):**
   - Generate ephemeral `spend_auth = Zeroizing::new(format!("runtime-spend-auth-{now_unix}"))`.
   - Build sanitized non-PII activity label: e.g. `"Zap · <first 8 hex of recipient_pubkey>"` (NEVER embed raw `lud16` email-like string or raw comment in wallet activity labels!).
   - Debit strictly via **`self.wallet_for_slot(slot).execute_payment_with_label(&idempotency_key, &pr, amount_sats, &sanitized_label, Some(spend_auth.as_str()), now_unix)`** (**NEVER** hardcoding `self.wallet`!):
     - Enforces slot Spark balance check (`WalletInsufficientBalance`) and adapter-level `idempotency_key` + target guard.
8. **Step 8 — Commit Customer-Side Payout Pin & Return Structured DTO (`SEC-P4S6-SPEC-11`):**
   - Only AFTER `execute_payment_with_label` succeeds (status `Settled` or `PendingVerification`), call `self.record_confirmed_merchant_payout_pin(&recipient_pubkey, &classified_target, was_confirmed_change_or_heal, relay_payout_target_updated_at_unix, now_unix, trace_id)?` (§2).
   - Encode and return `SendNip57ZapReceiptDto` as JSON in `RuntimeCommandResponse.payload`:

```rust
/// Ephemeral FFI return DTO for `SendNip57Zap`.
/// SECURITY INVARIANT (`SEC-P4S6-SPEC-11` / R3.3 Class 5): MUST NEVER be logged into telemetry
/// or persisted into `LocalPersistencePort` (contains signed `kind: 9734` `zap_request_event`
/// and `bolt11_payment_hash`). Manual `fmt::Debug` redacts `zap_request_event` and `bolt11_payment_hash`!
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendNip57ZapReceiptDto {
    pub payment_receipt: PaymentReceipt,
    pub zap_request_event: NostrEventEnvelope,
    pub lnurl_nostr_pubkey: String,
    pub bolt11_payment_hash: String,
    pub scope: RelayScope,
}
```

#### Mandatory Slot-Isolation `NEG` Test (`SEC-P4S6-SPEC-02`)
`tests/neg_suites/tests/slice6_live_boundaries_and_r3.rs` MUST include a dedicated test asserting:
1. Provisioning both Personal and Shop vaults, unlocking **only Personal Spend PIN** (while Shop vault is absent OR Shop Spend PIN is locked/expired), and dispatching `SendNip57Zap { slot: ProfileSlot::Shop, ... }` fails closed with `ErrorCode::KeystoreUnavailable` / `ErrorCode::PinLockedCooldown` (`0` HTTP calls, `0` debit on either wallet).
2. Provisioning both vaults, funding both `wallet` and `shop_wallet`, unlocking Shop Spend PIN, and executing `SendNip57Zap { slot: ProfileSlot::Shop, amount_sats: 1_000, ... }` signs `kind: 9734` with `shop_vault`'s pubkey and debits **`shop_wallet` ONLY** (`0` change in Personal `wallet.balance_sats()` and `0` Personal activity entries!).

### 1.3 Flutter Facade & UI Wiring (`AppRuntimeFacade` / `RustFfiRuntimeFacade` / Tier 3)

1. **`apps/client_flutter/lib/application/app_runtime_facade.dart` (Tier 2):**
   - Extend `WalletOperationResult`:
     ```dart
     class WalletOperationResult {
       const WalletOperationResult({
         required this.success,
         required this.traceId,
         this.invoiceOrReceipt,
         this.zapRequestEventJson,
         this.pendingConfirmTargetSha256,
         this.errorCode,
         this.errorMessage,
       });

       final bool success;
       final String traceId;
       final String? invoiceOrReceipt;
       final String? zapRequestEventJson;
       /// Canonical 64-hex target digest returned in `DomainError.safe_detail`
       /// (`confirm_target_sha256=<64hex>`) on `WALLET_PAYOUT_TARGET_RECENTLY_CHANGED`.
       final String? pendingConfirmTargetSha256;
       final String? errorCode;
       final String? errorMessage;

       bool get requiresPayoutChangeConfirmation =>
           !success &&
           errorCode == 'WALLET_PAYOUT_TARGET_RECENTLY_CHANGED' &&
           pendingConfirmTargetSha256 != null &&
           pendingConfirmTargetSha256!.length == 64;
     }
     ```
   - Extend `AppRuntimeFacade` using **target-bound single-use `String? confirmedTargetSha256`** (ZERO bare boolean confirmation flags — `SEC-P4S6-SPEC-04`!):
     - Update `executeSendPayment` with backward-compatible optional named args:
       ```dart
       WalletOperationResult executeSendPayment(
         String target,
         int amountSats, {
         String memo = '',
         String? merchantPubkey,
         String? confirmedTargetSha256,
         int? relayPayoutTargetUpdatedAtUnix,
       });
       ```
     - Add canonical NIP-57 Zap method:
       ```dart
       WalletOperationResult sendNip57Zap({
         required String recipientPubkey,
         required String recipientLud16,
         required int amountSats,
         String scope = 'LOCAL_COMMUNITY',
         String? originScope,
         String? targetEventId,
         String? targetAddress,
         String comment = '',
         bool isRestrictedChannel = false,
         List<String> publicRelays = const <String>[],
         String? confirmedTargetSha256,
         int? relayPayoutTargetUpdatedAtUnix,
         String slot = 'personal',
       });
       ```
   - **`FakeAppRuntimeFacade` Parity:** Implement `sendNip57Zap` enforcing Web read-only (`KEYSTORE_UNAVAILABLE`), Decision A2 (`WALLET_BACKUP_REQUIRED`), slot-isolated Spend PIN (`PIN_LOCKED_COOLDOWN`), balance check (`WALLET_INSUFFICIENT_BALANCE`), customer-side target-bound single-use 72h anti-swap check (`WALLET_PAYOUT_TARGET_RECENTLY_CHANGED` with `pendingConfirmTargetSha256`), 120s duplicate guard (`WALLET_DUPLICATE_PAYMENT_GUARD`), incrementing target post zap counter when `targetEventId != null`, and emitting a deterministic `zapRequestEventJson`.
2. **`apps/client_flutter/lib/application/rust_ffi_runtime_facade.dart` (Tier 2):**
   - Implement `sendNip57Zap(...)` dispatching `{"command": "send_nip57_zap", ...}` (passing `origin_scope` and `confirmed_target_sha256` when non-null) through existing `pca_runtime_dispatch_json`, parsing `confirm_target_sha256=<64hex>` from `DomainError.safe_detail` into `WalletOperationResult.pendingConfirmTargetSha256`, refreshing Rust snapshot balance/activities on success, incrementing `_rustPostZapDeltas[targetEventId]` when `targetEventId != null`, and returning `WalletOperationResult` with `zapRequestEventJson` and canonical `errorCode`/`traceId` (NEVER logging `zapRequestEventJson`!).
   - Route `zapTownsquarePost(String postId, int amountSats)` through `sendNip57Zap(...)` using the post's `authorPubkey`, `authorLud16`, active `scope`, `originScope`, and `isRestrictedChannel` so **zero** native Post zaps bypass Rust!
   - Update `executeSendPayment(...)` to pass optional `merchant_pubkey`, `confirmed_target_sha256`, and `relay_payout_target_updated_at_unix` to `{"command": "execute_send_payment", ...}`.
3. **Tier 3 UI Wiring (`bitcoin_amount_sheet.dart`, `public_profile_sheet.dart`, `app_shell.dart`):**
   - Extend `BitcoinAmountSheet` / `showBitcoinAmountSheet` (`apps/client_flutter/lib/presentation/screens/bitcoin_amount_sheet.dart`) with optional named fields: `recipientPubkey`, `zapScope` (`'LOCAL_COMMUNITY'` | `'PUBLIC_INTERNATIONAL'`), `zapOriginScope`, `targetEventId`, `targetAddress`, `isRestrictedChannel`, `relayPayoutTargetUpdatedAtUnix`.
   - Maintain target-bound state `String? _confirmedTargetSha256` (NEVER a bare boolean!) inside `_BitcoinAmountSheetState`:
     - Clear `_confirmedTargetSha256 = null` **immediately** whenever the recipient field/selection changes (`onChanged` / `didUpdateWidget` / contact picker) AND **immediately after every submission attempt** (`finally` / post-call)!
   - In `bitcoin_amount_sheet.dart:_submitAction()` (`L481-560`):
     - `BitcoinAmountSheetMode.profileZap` MUST call `widget.facade.sendNip57Zap(..., confirmedTargetSha256: pendingHash)` (NOT `executeSendPayment`!).
     - `BitcoinAmountSheetMode.send` & `BitcoinAmountSheetMode.marketPay` MUST pass `merchantPubkey: widget.recipientPubkey`, `confirmedTargetSha256: pendingHash`, and `relayPayoutTargetUpdatedAtUnix: widget.relayPayoutTargetUpdatedAtUnix` to `executeSendPayment(...)`.
     - Capture `final String? pendingHash = _confirmedTargetSha256; _confirmedTargetSha256 = null;` before calling the facade so a confirmation digest can NEVER linger across retries or recipient edits!
     - If `!res.success && res.requiresPayoutChangeConfirmation`: store `_pendingConfirmTargetSha256 = res.pendingConfirmTargetSha256` and render an explicit inline blocking confirmation banner ("Payout address changed within the last 72 hours — verify directly with the recipient before paying") with explicit **Cancel** (clears `_pendingConfirmTargetSha256`) and **Confirm & Pay** (sets `_confirmedTargetSha256 = _pendingConfirmTargetSha256`, clears `_pendingConfirmTargetSha256`, and resubmits — NEVER auto-confirming!).
   - In `app_shell.dart` & `public_profile_sheet.dart`:
     - Profile Zap CTA opens `BitcoinAmountSheet(mode: BitcoinAmountSheetMode.profileZap, recipientPubkey: ..., recipientTarget: ..., zapScope: ..., zapOriginScope: ..., relayPayoutTargetUpdatedAtUnix: ...)`.
     - Townsquare Post Zap action calls `facade.sendNip57Zap(...)`; if `res.requiresPayoutChangeConfirmation`, opens an explicit confirmation modal bound strictly to `res.pendingConfirmTargetSha256` before retrying with `confirmedTargetSha256: res.pendingConfirmTargetSha256`.

---

## 2. `SEC-P4S5-CODE-06` (b) — Customer-Side Persistent `last_seen_target` 72h Anti-Swap Check

### 2.1 Threat Addressed, Unified Canonicalization & Ephemeral BOLT11 Separation (`SEC-P4S6-SPEC-04`)

A compromised community relay or hijacked merchant profile (`kind: 0` / `lud16`) could silently swap a merchant's payout Lightning Address (`mamagrace@kijiji.app` → `attacker@evil.example`) and backdate or omit relay-side `payout_target_updated_at_unix`. Relying solely on relay-supplied timestamps violates zero-trust defense-in-depth (`SEC-P4S5-CODE-06 (b)`).

**Critical R3.3 / `assert_zero_secret_bytes` Discovery:**
`InMemoryLocalPersistence::assert_zero_secret_bytes` (`crates/test-doubles/src/lib.rs:143`) runs `core_redaction::scrub_text_value` over every persisted value and fails closed (`TelemetryRedactionBreach`) if persisted bytes contain email-formatted strings (`user@domain`, Class 14) or `/.well-known/lnurlp/` paths (Class 6). Persisting plaintext `lud16` or LNURL URLs in unencrypted local cache would therefore BOTH leak merchant identifiers at rest AND trip R3.3 redaction guards.

**Architectural Invariant 1 — Zero Plaintext PII at Rest & Unified Target Canonicalization (`SEC-P4S6-SPEC-04`):**
`LocalPersistencePort` MUST persist ONLY a domain-separated cryptographic digest of the canonicalized reusable payout target — **NEVER plaintext `lud16`, raw LNURL URLs, or BOLT11 invoices**. Crucially, BOTH `LightningAddress` (`local@domain`) and equivalent `LnurlHttps` (`https://domain[:443]/.well-known/lnurlp/local[/]`) MUST normalize to the **exact same canonical string** before hashing (eliminating both false positives when toggling representations and representation-swapping evasion!):

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayoutTargetClass {
    /// Reusable merchant target pinned in `LocalPersistencePort` (`merchant_payout_pins`):
    /// - `LightningAddress` (`local@domain`) AND `LnurlHttps` (`https://domain[:443]/.well-known/lnurlp/local[/]`)
    ///   BOTH canonicalize identically to: `https://{domain_lower}/.well-known/lnurlp/{local_lower}`
    ///   (trim whitespace, lowercase scheme & host, strip explicit `:443`, strip trailing `/`, lowercase local handle).
    /// - Static `SparkAddress` (`spark1...`): trimmed + ASCII lowercase.
    /// - Static L1 Bitcoin address: trimmed + ASCII lowercase for Bech32/Bech32m (`bc1...`), exact case-preserved for Base58 (`1...`/`3...`).
    /// Digest: `lower_hex(SHA-256("pca:payout-target:v1:" || canonical_target))`
    ReusableMerchantTarget { target_sha256: String },

    /// Single-use ephemeral mainnet BOLT11 invoice (`lnbc...`):
    /// - MUST STILL enforce the 72h warning on `relay_payout_target_updated_at_unix` (with single-use challenge
    ///   bound to `lower_hex(SHA-256("pca:payout-target:v1:bolt11:" || invoice_lower))`).
    /// - MUST NEVER be hashed into or overwrite `merchant_payout_pins[merchant_pubkey]`!
    EphemeralBolt11Mainnet { challenge_target_sha256: String },
}
```

**Architectural Invariant 2 — Target-Bound Single-Use Volatile Confirmation Challenge (`SEC-P4S6-SPEC-04`):**
Bare boolean confirmation (`confirm_payout_target_change: bool`) is **FORBIDDEN** (defeats TOCTOU target swap between user clicking "Confirm" and submission, and defeats replay!).
- `AppRuntime` stores a bounded (`<= 64` entries, oldest/expired evicted) volatile RAM table `pending_payout_confirmations: Mutex<BTreeMap<(Option<String>, String), i64>>` mapping `(merchant_pubkey, expected_target_sha256) -> issued_at_unix` (`ClockPort`).
- Whenever the 72h anti-swap guard blocks a payment/zap with `ErrorCode::WalletPayoutTargetRecentlyChanged`:
  1. Prune entries older than `120s` (`now - issued_at_unix > 120` or `now < issued_at_unix`).
  2. Insert `(merchant_pubkey, target_sha256) -> now_unix`.
  3. Return `DomainError::new(ErrorCode::WalletPayoutTargetRecentlyChanged, "app-runtime", trace_id).with_detail(format!("confirm_target_sha256={target_sha256}"))`.
- On resubmission, an override is accepted **STRICTLY IF ALL 3 HOLD**:
  1. `confirmed_target_sha256` is `Some(provided)` passing `is_canonical_hex64(provided)`,
  2. `provided` equals the presented `target_sha256` in **constant time** (`constant_time_eq_bytes(provided.as_bytes(), target_sha256.as_bytes())`), AND
  3. An entry for `(merchant_pubkey, target_sha256)` exists in `pending_payout_confirmations`, is unexpired (`0 <= now_unix - issued_at_unix <= 120`), and is **atomically consumed (`.remove()`)** so the confirmation can NEVER be replayed!
- `pending_payout_confirmations` is **unconditionally cleared & zeroized in `wipe_all_volatile_state()`**.

### 2.2 Persistent Record Schema (`LocalPersistencePort`)

- **Port:** Existing `LocalPersistencePort` (`crates/core-ports/src/determinism.rs:39-45` — zero new traits needed!).
- **Namespace:** `"merchant_payout_pins"` (`pub const NS_MERCHANT_PAYOUT_PINS: &str = "merchant_payout_pins";`)
- **Key:** Canonical 64 lowercase hex `merchant_pubkey` (strictly validated via `is_canonical_hex64` before `get`/`put`).
- **Value (UTF-8 JSON bytes):**

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerchantPayoutPinRecord {
    pub schema_version: u8,          // MUST be 1
    pub merchant_pubkey_hex64: String, // MUST equal queried key!
    pub target_sha256: String,       // MUST satisfy is_canonical_hex64 (zero PII / zero email / zero secret)
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub last_changed_unix: Option<i64>,
}
```

**Strict Decode Validation (`SEC-P4S6-SPEC-04`):** On every read from `LocalPersistencePort`, `decode_and_verify_payout_pin_record(bytes, queried_pk)` MUST verify:
1. Valid JSON deserialization into `MerchantPayoutPinRecord`,
2. `record.schema_version == 1`,
3. `record.merchant_pubkey_hex64 == queried_pk`, AND
4. `is_canonical_hex64(&record.target_sha256)`.
Any failure treats the row as **corrupt (Row 9 below)** — failing closed with `ErrorCode::WalletPayoutTargetRecentlyChanged` and issuing a target-bound pending challenge. On explicit target-bound self-heal confirmation + payment success, write a fresh valid record stamping **`last_changed_unix = Some(now)`**!

### 2.3 Wiring `LocalPersistencePort` into `AppRuntime` (`SEC-P4S6-SPEC-04`, `SEC-P4S6-SPEC-11`)

Extend `AppRuntime` (`crates/app-runtime/src/lib.rs:547-560`) with `persistence: Arc<dyn LocalPersistencePort>`, `lnurl_client: Arc<dyn LnurlHttpClientPort>`, `pending_payout_confirmations`, and `recent_zap_attempts`:
- Preserve exact existing signatures verbatim (`SEC-P4S6-SPEC-11`):
  - **`AppRuntime::new(is_web_surface: bool, clock: Arc<dyn ClockPort>) -> Self`** (`crates/app-runtime/src/lib.rs:570`)
  - **`AppRuntime::new_with_entropy(is_web_surface: bool, clock: Arc<dyn ClockPort>, entropy: Arc<dyn EntropyPort>) -> Self`** (`crates/app-runtime/src/lib.rs:575`)
  Both default to an internal `VolatilePersistenceStore` (`LocalPersistencePort`) + default fail-closed `PinnedLnurlHttpsClient` (with `DisabledLiveTlsConnector` unless `live-tls` is enabled).
- Add **`AppRuntime::new_with_ports(is_web_surface: bool, clock: Arc<dyn ClockPort>, entropy: Arc<dyn EntropyPort>, persistence: Arc<dyn LocalPersistencePort>, lnurl_client: Arc<dyn LnurlHttpClientPort>) -> Self`** so:
  - Native mobile/desktop builds inject durable non-secret SQLite/file-backed `LocalPersistencePort` (surviving app restarts).
  - Web (`is_web_surface == true`) uses strictly RAM-only `VolatilePersistenceStore` (`DAG-04`).
  - Deterministic tests inject `InMemoryLocalPersistence` and prove cold-restart durability via `InMemoryLocalPersistence::reload_from_snapshot()`.
- **Explicit Durability Boundary Across `wipe_all_volatile_state()` (`SEC-P4S6-SPEC-04`):**
  - `wipe_all_volatile_state()` MUST wipe and zeroize all volatile RAM state (vaults, wallets, admission caches, delegations, feeds, market listings, profiles, DMs, `pending_payout_confirmations`, and `recent_zap_attempts`),
  - AND MUST **explicitly PRESERVE durable native `merchant_payout_pins` in `self.persistence`** so locking/wiping a session can NEVER erase customer-side merchant anti-swap pins and enable a post-lock silent swap attack! (Because `merchant_payout_pins` holds strictly zero-PII SHA-256 digests + unix timestamps and zero keys/secrets, preserving it across session lock satisfies both anti-swap integrity and R3.3 hygiene.)

### 2.4 Exact Fail-Closed Anti-Swap State Machine

Extend `RuntimeCommand::ExecuteSendPayment` (`crates/app-runtime/src/lib.rs:192-198`) with backward-compatible optional fields:
```rust
ExecuteSendPayment {
    idempotency_key: String,
    target: String,
    amount_sats: u64,
    #[serde(default)]
    label: String,
    #[serde(default)]
    merchant_pubkey: Option<String>,
    #[serde(default)]
    confirmed_target_sha256: Option<String>,
    #[serde(default)]
    relay_payout_target_updated_at_unix: Option<i64>,
}
```

**Mandatory Pre-Spend Checks (`SEC-P4S6-SPEC-04`):**
- If `merchant_pubkey` is `Some(ref pk)`: validate **`is_canonical_hex64(pk)`** first — fail closed (`ErrorCode::ProfileMetadataInvalid`) on malformed pubkey; NEVER silently skip pinning!
- **Even when `merchant_pubkey` is `None`:** STILL check `relay_payout_target_updated_at_unix` against `now_unix` (`ClockPort`): if `Some(ts)` with `now < ts || now - ts <= 259_200`, require valid target-bound single-use `confirmed_target_sha256` challenge (failing closed with `WalletPayoutTargetRecentlyChanged` otherwise)!
- **When target is `PayoutTargetClass::EphemeralBolt11Mainnet`:** Enforce the 72h warning whenever `relay_payout_target_updated_at_unix` is within 72h (or future-dated) using the ephemeral invoice's `challenge_target_sha256`, **WITHOUT** looking up, comparing against, or overwriting `merchant_payout_pins[merchant_pubkey]`!
- **When `merchant_pubkey` is `Some(pk)` AND target is `PayoutTargetClass::ReusableMerchantTarget`:** Evaluate the full persistent pin state machine below strictly via `now = self.security.now_unix()` (`ClockPort` — `SEC-P3-05`, NEVER relay wall-clock) and `MERCHANT_PAYOUT_TARGET_CHANGED_WARN_SECONDS = 72 * 3600` (`259_200`s, `crates/core-types/src/constants.rs:27`):

| Local Persistence State (`merchant_payout_pins[pk]`) | Condition (`now` from `ClockPort`) | Valid Single-Use `confirmed_target_sha256`? | Outcome | Persistence Mutation (ONLY after payment succeeds!) |
| :--- | :--- | :--- | :--- | :--- |
| **1. First Sighting (`None`)** | `relay_ts` is `None` OR `now - relay_ts > 259_200` | No or Yes | **ALLOW** | Write `first_seen=now`, `last_seen=now`, `last_changed=relay_ts` |
| **2. First Sighting (`None`)** | `relay_ts == Some(ts)` AND (`now < ts` OR `now - ts <= 259_200`) | **No** (or expired/mismatched/replayed) | **BLOCK (`WalletPayoutTargetRecentlyChanged` + store challenge)** | **NO WRITE** |
| **3. First Sighting (`None`)** | Same as Row 2 | **Yes** (constant-time match + `.remove()` consumed) | **ALLOW** | Write `first_seen=now`, `last_seen=now`, `last_changed=Some(ts)` |
| **4. Existing Record — SAME `target_sha256`** | `effective_changed = max(local.last_changed_unix, relay_ts)` is `None` OR `now - effective_changed > 259_200` | No or Yes | **ALLOW** | Preserve `first_seen`/`last_changed`, update `last_seen=now` |
| **5. Existing Record — SAME `target_sha256`** | `effective_changed == Some(ts)` AND (`now < ts` OR `now - ts <= 259_200`) | **No** | **BLOCK (`WalletPayoutTargetRecentlyChanged` + store challenge)** | **NO WRITE** |
| **6. Existing Record — SAME `target_sha256`** | Same as Row 5 | **Yes** (consumed) | **ALLOW** | Preserve `first_seen`, update `last_seen=now`, `last_changed=Some(ts)` |
| **7. Existing Record — DIFFERENT `target_sha256` (SWAP DETECTED!)** | Any timestamp (even if `relay_ts` is `None` or > 72h old!) | **No** | **BLOCK (`WalletPayoutTargetRecentlyChanged` + store challenge)** | **NEVER OVERWRITE PIN!** Old `target_sha256` remains pinned until confirmed. |
| **8. Existing Record — DIFFERENT `target_sha256` (SWAP CONFIRMED)** | Explicit target-bound single-use confirmation + active Spend PIN | **Yes** (consumed) | **ALLOW** | Update `target_sha256=presented_hash`, preserve `first_seen`, set `last_seen=now`, set **`last_changed_unix = Some(now)`** (so unconfirmed follow-up payments within 72h still warn!). |
| **9. Corrupted Row (bad JSON, `schema_version != 1`, `merchant_pubkey_hex64 != pk`, or invalid `target_sha256`)** | Any | **No** -> **BLOCK (`WalletPayoutTargetRecentlyChanged` + store challenge)**; **Yes** (consumed) -> **ALLOW** | Fail closed on corruption; never silently accept. | On confirmed self-heal after payment success: write fresh valid record with `first_seen=now`, `last_seen=now`, **`last_changed_unix = Some(now)`**! |

**Reuse of Existing Engine Rule:** Implement the pure decision function `evaluate_customer_payout_pin(...)`, `classify_and_hash_payout_target_v1(...)`, and `decode_and_verify_payout_pin_record(...)` directly alongside `check_merchant_payout_target_change` in `crates/core-protocol-engine/src/commerce.rs` so the 72-hour threshold, representation canonicalization, and fail-closed clock-rollback semantics (`now < ts`) remain a single deterministic pure module with zero I/O.

---

## 3. `SEC-P4S5-CODE-06` (c) — Tier-1 SSRF-Pinned HTTPS LNURL Client & Opt-In Live Feature Gates

### 3.1 Workspace `Cargo.lock` & `deny.toml` Audit (Zero-New-Crate Design)

Direct audit of `Cargo.lock` and `deny.toml` confirms:
- **Forbidden:** `reqwest` is explicitly denied in `deny.toml:27` (`{ name = "reqwest", wrappers = [] }`).
- **Already Locked in `Cargo.lock` (Zero New External Dependencies Required!):**
  - `tokio = "1.54.1"`, `hyper = "1.13.1"`, `hyper-util = "0.1.22"`, `http = "1.6.0"`, `http-body = "1.1.0"`, `http-body-util = "0.1.5"`, `httparse = "1.10.1"`, `bytes = "1.12.2"`, `url = "2.5.9"`, `form_urlencoded = "1.2.3"`, `percent-encoding = "2.3.2"`, `tokio-tungstenite = "0.29.0"`, `axum = "0.8.9"`.
- **Not Yet in `Cargo.lock`:** `rustls`, `tokio-rustls`, `webpki-roots`, `breez-sdk-spark`, `nostr-sdk`.

Therefore, Slice 6 implements the **complete Tier-1 SSRF-pinned HTTP/1.1 transport** in `crates/adapter-wallet-spark/src/lnurl_http.rs` using **only already-locked crates (`tokio` + `hyper 1.13` + `hyper-util 0.1` + `http 1.6` + `http-body-util 0.1` + `bytes` + `url`)**, keeping `just verify-r3-gate` (`cargo test --workspace --offline`) at **0 new crates** while cleanly separating TLS / Spark SDK / Relay TLS behind opt-in Cargo feature gates (§3.5).

### 3.2 Canonical Pure SSRF Validator (`crates/core-protocol-engine/src/ssrf.rs`, `SEC-P4S6-SPEC-09`)

Promote and unify the pure zero-I/O SSRF IP & URL validator currently in `crates/adapter-push-allowlist/src/lib.rs:288-378` into **`crates/core-protocol-engine/src/ssrf.rs`** so `adapter-push-allowlist`, `handles_and_profiles`, and `adapter-wallet-spark` share ONE canonical audited implementation with zero rule drift:

1. **Unified `is_valid_public_fqdn(domain: &str) -> bool` (`SEC-P4S6-SPEC-09`):**
   - Rejects empty, `> 253` bytes, non-ASCII, uppercase, control chars, IPv4/IPv6 literals, single-label hostnames, leading/trailing dots, leading/trailing label hyphens, `xn--` Punycode IDN labels, AND private/special-use TLDs:
     - `localhost`, `.localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.home`, **`.onion`**, **`.corp`**, **`.intranet`**.
   - Delegate `core_protocol_engine::handles_and_profiles::is_valid_public_fqdn` directly to `ssrf::is_valid_public_fqdn`.
2. **Mandatory URL Pre-Validation (`validate_lnurl_https_url(raw_url, trace_id) -> Result<ValidatedHttpsUrl, DomainError>`):**
   - Total length `<= 2048` bytes; reject leading/trailing whitespace, ASCII control chars, BiDi overrides, backslashes `\`, fragments `#`, and userinfo `@`.
   - Scheme check:
     - `http://` (case-insensitive) → fail closed with **`ErrorCode::WalletPlaintextHttpLnurlBlocked`**.
     - Anything other than `https://` → fail closed with **`ErrorCode::WalletLnurlSsrfBlocked`**.
   - Port check: omitted or explicitly `443` ONLY; any other port → **`ErrorCode::WalletLnurlSsrfBlocked`**.
   - Host check: MUST pass `ssrf::is_valid_public_fqdn(&host_lower)`.
   - Returns `ValidatedHttpsUrl { fqdn: String, port: u16 /* 443 */, path_and_query: String }`.
3. **Parameterized Post-DNS Global-Unicast IP Filtering (`SEC-P4S6-SPEC-09`):**
   - Expose parameterized functions:
     ```rust
     pub fn validate_resolved_dial_ip_with_code(
         ip: IpAddr,
         error_code: ErrorCode,
         module_boundary: &'static str,
         trace_id: &str,
     ) -> Result<(), DomainError>;

     pub fn validate_resolved_dial_ips_with_code(
         ips: &[IpAddr],
         error_code: ErrorCode,
         module_boundary: &'static str,
         trace_id: &str,
     ) -> Result<IpAddr, DomainError>;
     ```
     - `adapter-push-allowlist` calls with `ErrorCode::PushSsrfBlocked` (preserving 100% existing push error-code semantics!).
     - `adapter-wallet-spark` calls with `ErrorCode::WalletLnurlSsrfBlocked`.
   - Reject empty `ips` slice; validate **EVERY** IP in `ips` (fail closed if *any* returned A/AAAA record is non-global-unicast — defeats mixed public+private DNS RRset smuggling!).
   - **Blocked IPv4 CIDRs:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (incl. `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4` (incl. `255.255.255.255`).
   - **Blocked IPv6 Ranges (Strict Global-Unicast Allowlist `2000::/3` minus exclusions — `SEC-P4S6-SPEC-09`):**
     - Any address where `segs[0] & 0xe000 != 0x2000` is **REJECTED** (blocking `::/128`, `::1/128`, `::/96`, `::ffff:0:0/96` [also checked via `v6.to_ipv4_mapped()` defense-in-depth], `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `fc00::/7`, `fe80::/10`, `ff00::/8`).
     - Explicit exclusions inside `2000::/3`:
       - `2001::/32` (Teredo)
       - `2001:2::/48` (BMWG benchmarking)
       - `2001:10::/28` (ORCHID)
       - `2001:20::/28` (ORCHIDv2)
       - `2001:db8::/32` (RFC 3849 documentation)
       - `2002::/16` (6to4)
       - **`3fff::/20` (RFC 9637 documentation: `segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000`)**
   - **New Canonical Error Code (`crates/core-types/src/error.rs`):** Add `ErrorCode::WalletLnurlSsrfBlocked` (`"WALLET_LNURL_SSRF_BLOCKED"`), keeping `WalletPlaintextHttpLnurlBlocked` dedicated to `http://` scheme rejections (`NEG-07`).

### 3.3 `LnurlHttpClientPort` Trait (`crates/core-ports/src/domain.rs`)

Add `LnurlHttpClientPort` directly beneath Domain Port #6 (`WalletPaymentPort`, `crates/core-ports/src/domain.rs:156-171`) explicitly documented as a **BC-03 Wallet Transport Sub-Port** (preserving the canonical 11 MVP + 1 Reserved top-level Domain Port count):

```rust
/// Sub-port of #6 `WalletPaymentPort` (`BC-03` Tier 1 Immutable — `SEC-P4S5-CODE-06` (c)).
/// Strict SSRF-pinned HTTPS JSON GET transport for LNURL-pay (`LUD-06`/`LUD-16`/`NIP-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LnurlHttpResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
}

pub trait LnurlHttpClientPort: Send + Sync {
    /// Fetches a bounded (`<= 32 KiB`) HTTP 200 `application/json` HTTPS payload with `0` redirects,
    /// `<= 5s` total timeout, post-DNS global-unicast IP filtering, and socket-level IP+SNI pinning.
    fn get_https_json(&self, url: &str, trace_id: &str) -> Result<LnurlHttpResponse, DomainError>;
}
```

### 3.4 Real Socket-Pinned Transport (`crates/adapter-wallet-spark/src/lnurl_http.rs`, `SEC-P4S6-SPEC-09`)

Define two narrow injectable Tier-1 seams inside `adapter-wallet-spark::lnurl_http`:
```rust
pub trait DnsResolver: Send + Sync {
    fn resolve(&self, fqdn: &str, port: u16) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + '_>>;
}

pub trait PinnedTlsConnector: Send + Sync {
    type Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static;

    /// Connects directly to `pinned_addr` (ZERO DNS re-resolution!) and completes a TLS
    /// handshake with SNI and X.509 hostname verification strictly bound to `verified_fqdn`.
    fn connect_pinned(
        &self,
        pinned_addr: SocketAddr,
        verified_fqdn: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + '_>>;
}
```

`PinnedLnurlHttpsClient<R: DnsResolver, T: PinnedTlsConnector>` enforces ALL invariants inside a **single end-to-end `tokio::time::timeout(Duration::from_millis(5_000), ...)`** covering DNS + TCP + TLS + HTTP headers + full body streaming:

| Invariant | Exact Enforcement | Failure `ErrorCode` |
| :--- | :--- | :--- |
| **HTTPS-Only** | Reject `http://` -> `WalletPlaintextHttpLnurlBlocked`; non-`https://` or non-443 port -> `WalletLnurlSsrfBlocked` | `WalletPlaintextHttpLnurlBlocked` / `WalletLnurlSsrfBlocked` |
| **Zero DNS Rebinding** | Resolve `fqdn` once via `DnsResolver` -> validate ALL returned IPs via `validate_resolved_dial_ips_with_code(..., ErrorCode::WalletLnurlSsrfBlocked, ...)` -> construct `SocketAddr::new(validated_ip, 443)` -> pass `SocketAddr` directly to `PinnedTlsConnector::connect_pinned(pinned_addr, &fqdn)` (TCP dials IP literal, NEVER hostname; TLS SNI + cert check pinned to `fqdn`) | `WalletLnurlSsrfBlocked` |
| **Pinned `Host` Header & Bounded Header Buffer (`SEC-P4S6-SPEC-09`)** | `hyper::client::conn::http1::Builder::new().max_buf_size(16 * 1024)` (bounding header buffer memory!) + assert `res.headers().len() <= 64`; `GET <path_and_query>` with explicit `Host: <fqdn>`, `Accept: application/json`, `Connection: close`, ZERO cookies, ZERO `Authorization`, ZERO `X-Forwarded-*` | `WalletLnurlSsrfBlocked` |
| **`max_redirects = 0`** | Any `300..=399` HTTP response status aborts immediately without reading `Location` or following redirect | `WalletLnurlSsrfBlocked` |
| **Strict HTTP `200 OK` + `Content-Type: application/json*` (`SEC-P4S6-SPEC-09`)** | Reject any non-`200` status code (never parsing HTML/text error pages!) AND require `Content-Type` header media type (trimmed, case-insensitive, stripping `; ...` params) to equal `"application/json"` | `WalletSspUnreachable` (non-200) / `WalletLnurlSsrfBlocked` (non-JSON `Content-Type`) |
| **`<= 32 KiB` Streaming Body Cap** | Fast-fail if `Content-Length > 32_768`, AND stream via `http_body_util::Limited::new(body, 32 * 1024).collect().await` so chunked/unbounded responses abort at byte `32_769` before buffering | `WalletLnurlSsrfBlocked` |
| **`<= 5s` Total Deadline** | Single `tokio::time::timeout(Duration::from_secs(5), ...)` enclosing entire DNS → TCP → TLS → headers → body read | `WalletSspUnreachable` |
| **Fail-Closed Default Offline Connector** | Without `live-tls` feature, `DisabledLiveTlsConnector::connect_pinned` returns `Err("live-tls feature not enabled")` -> mapped to `WalletSspUnreachable` (ZERO accidental plaintext fallback!) | `WalletSspUnreachable` |
| **Panic-Free Sync-to-Async Tokio Bridge (`SEC-P4S6-SPEC-09`)** | `LnurlHttpClientPort::get_https_json` is synchronous while `PinnedLnurlHttpsClient::get_https_json_async` is async. When called with NO active Tokio runtime (`tokio::runtime::Handle::try_current().is_err()`), build a single-thread `tokio::runtime::Builder::new_current_thread().enable_all().build()` and `block_on(fut)`. When called **inside** an existing Tokio runtime (including single-threaded `#[tokio::test]`!), execute `fut` inside a dedicated `std::thread::scope` / `std::thread::spawn` worker thread owning its own `new_current_thread()` runtime (never panicking with *"Cannot start a runtime from within a runtime"*!) | `WalletSspUnreachable` |

#### Deterministic Offline Testing Strategy (`0` Network Calls in CI, `SEC-P4S6-SPEC-09`)
1. **Pure Unit Tests (`core-protocol-engine` & `adapter-wallet-spark`):** Exhaustive table tests for every blocked IPv4 CIDR (`0.0.0.0`, `10.0.0.1`, `100.64.0.1`, `127.0.0.1`, `169.254.169.254`, `172.16.0.1`, `192.0.2.1`, `192.168.1.1`, `198.18.0.1`, `224.0.0.1`, `240.0.0.1`, `255.255.255.255`), every blocked IPv6 range (`::`, `::1`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `64:ff9b::1`, `fc00::1`, `fd12::1`, `fe80::1`, `ff02::1`, `2001:db8::1`, `2001::1`, `2002:0a00:0001::1`, **`3fff::1`**, **`3fff:0fff::1`**), mixed public+private RRset (`[93.184.216.34, 127.0.0.1]` -> rejected!), URL edge cases (`http://`, non-443 port, `@` userinfo, `\` backslash, IP literal, `xn--` Punycode, `.local`/`.onion`/`.corp`/`.intranet`/`.internal`).
2. **Real `hyper` Loopback Transport Tests (`#[cfg(test)]` ONLY in `adapter-wallet-spark`):**
   - **STRICT FEATURE-GATE INVARIANT (`SEC-P4S6-SPEC-09`):** `LoopbackTestConnector` MUST be compiled **strictly** under `#[cfg(test)]` — **NEVER** under `#[cfg(feature = "test-ffi-harness")]` or `#[cfg(feature = "test-fault-injection")]`!
   - Bind an in-process `hyper`/`tokio::net::TcpListener` on `127.0.0.1:0` and inject `#[cfg(test)]` `LoopbackTestConnector` (accepting a validated public IP `93.184.216.34:443` from the mock resolver, asserting `pinned_addr == 93.184.216.34:443` and `verified_fqdn == "pay.example.org"`, then piping over the local test `TcpStream`) to verify:
     - `Host: pay.example.org` header is strictly pinned;
     - `301`/`302`/`307`/`308` redirects fail closed (`WalletLnurlSsrfBlocked`, `0` redirects followed);
     - Non-`200` status (`404`/`500`) and non-`application/json` `Content-Type` (`text/html`) fail closed;
     - Oversized headers (`> 16 KiB` or `> 64` headers) fail closed;
     - `32,768`-byte JSON body succeeds while `32,769`-byte chunked body (without `Content-Length`!) aborts mid-stream (`WalletLnurlSsrfBlocked`);
     - Slow server stalling past timeout aborts cleanly within deadline (`WalletSspUnreachable`);
     - Calling synchronous `get_https_json(...)` from inside a single-threaded `#[tokio::test]` succeeds cleanly with zero runtime panic!
3. **Deterministic `MockLnurlHttpClient` (`crates/test-doubles/src/lib.rs`):** Implements `LnurlHttpClientPort` for `app-runtime` & `tests/neg_suites`, ALWAYS executing `validate_lnurl_https_url` + optional simulated `DnsResolver` IP validation via `validate_resolved_dial_ips_with_code` + `<= 32 KiB` check + `0`-redirect check + HTTP `200`/`application/json` check before returning canned `payRequest` metadata and `encode_deterministic_bolt11_for_nip57` invoices bound to the exact received `nostr` `kind: 9734` event!

### 3.5 Opt-In Live-Network Cargo Feature Gates (Offline CI Protection)

To preserve 100% offline-deterministic `just verify-r3-gate` (0 flakes, 0 internet calls, 0 unapproved crates) while making Phase 5 live bring-up a clean feature-flag activation:

| Crate | Cargo Feature | Default State | Purpose & Security Constraints |
| :--- | :--- | :--- | :--- |
| `adapter-wallet-spark` | `live-tls` | **Off** (`default = []`) | Activates `RustlsPinnedTlsConnector` (`rustls` + `tokio-rustls` + `webpki-roots`, TLS 1.3+, SNI + X.509 pinned to `verified_fqdn`, dialing validated `SocketAddr`). Pure Rust; zero OpenSSL; zero `reqwest`. |
| `adapter-wallet-spark` | `live-spark-sdk` | **Off** (`default = []`) | Activates real `breez-sdk-spark` adapter with **Bitcoin-only feature flags** (`default-features = false`, verified by CI `cargo metadata`/`cargo tree` gate per `ADR-0003` §4.1 #2 — zero altcoin/fiat-ramp modules; runtime-only API key injection per `CR-P3-07`, zero committed keys). |
| `adapter-relay-sync` | `live-relay-tls` | **Off** (`default = []`) | Activates `tokio-tungstenite` TLS (`rustls-tls-webpki-roots`) for live `wss://` community & international Nostr relay WebSockets. |

**Phase 4 Slice 6 Rule:** Declare the empty/gated feature stubs and trait seams cleanly in Phase 4 Slice 6 WITHOUT adding external optional crates to `Cargo.lock` yet, so `cargo test --workspace --offline`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, and `cargo deny check` stay 100% offline-hermetic. Vendoring/locking the optional live crates (`rustls`, `tokio-rustls`, `webpki-roots`, `breez-sdk-spark`) is gated on Phase 5 Staging Bring-Up with a dedicated `cargo deny` & `SEC-P3-05` audit pass.

---

## 4. `SEC-P4S5-CODE-06` (d) — `services/relay-server/src/main.rs` Fail-Closed `lnurl_profile` Env Parsing

### 4.1 Exact Environment Variable Specification (`SEC-P4S6-SPEC-06`)

Replace the hardcoded `lnurl_profile: None` at `services/relay-server/src/main.rs:104` and the hardcoded `min_sendable_msat = 1_000` / `max_sendable_msat = 10_000_000_000` at `services/relay-server/src/ws_transport/mod.rs:3965-3966` with a pure, fail-closed boot parser strictly aligned with live `core_types::CommunityLnurlMode` (`crates/core-types/src/models.rs:195-199`):

| Env Var | Type | Default (when ALL 9 `PCA_LNURL_*` are unset `None`) | Required when ANY `PCA_LNURL_*` is set (even empty!)? | Strict Validation Rule |
| :--- | :--- | :--- | :--- | :--- |
| `PCA_LNURL_MODE` | `CommunityLnurlMode` | N/A (`profile: None`) | **Yes** | Case-insensitive trimmed matching live enum variants: `"mode_a"` / `"self_hosted_community_lnurl"` (`CommunityLnurlMode::SelfHostedCommunityLnurl`), `"mode_b"` / `"breez_managed_custom_domain"` (`CommunityLnurlMode::BreezManagedCustomDomain`), or `"mode_c"` / `"shared_fallback_domain"` (`CommunityLnurlMode::SharedFallbackDomain`). Empty or any other value → **FAIL CLOSED**. |
| `PCA_LNURL_DOMAIN` | Public FQDN | N/A | **Yes** | Non-empty; MUST pass `ssrf::is_valid_public_fqdn` (lowercase normalized; rejects `localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.home`, `.onion`, `.corp`, `.intranet`, IP literals, `xn--`, whitespace, paths, ports). In Mode A, MUST also satisfy `lnurl_domain != blossom_host` inside `run_startup_preflight`! |
| `PCA_LNURL_NIP05_DOMAIN` | Public FQDN | `None` (or explicit `PCA_LNURL_DOMAIN`) | No | If set & non-empty, MUST pass `ssrf::is_valid_public_fqdn`. If set to empty/whitespace → **FAIL CLOSED**. |
| `PCA_LNURL_NOSTR_PUBKEY` | Hex64 | N/A | **Yes** | Non-empty; canonical 64 lowercase hex (`is_canonical_hex64`). MUST NOT equal `OWNER_PUBKEY` or any human member in `community_members`. |
| `PCA_LNURL_ZAP_PUBLISHER_PUBKEY` | Hex64 | `None` | **Yes in Mode A** (`SelfHostedCommunityLnurl`); **FORBIDDEN in Mode B / Mode C** | In Mode A: MUST be present, non-empty, valid `is_canonical_hex64`, AND distinct from `OWNER_PUBKEY` and every human `community_members` pubkey! **Reconciled Mode A policy (`LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md:200`):** MAY equal `PCA_LNURL_NOSTR_PUBKEY` (permitting Mode A's dedicated non-human LNURL daemon key to both sign and publish) OR be a distinct dedicated non-human publisher key. In Mode B/C: if set (non-empty OR empty when invalid) → **FAIL CLOSED**. |
| `PCA_LNURL_EXPOSE_PUBLIC_NIP05` | Strict bool | `false` | No | Strictly `"true"` or `"false"` (case-insensitive trimmed). `"1"`, `"yes"`, empty string, etc. → **FAIL CLOSED**. |
| `PCA_LNURL_ALLOW_CUSTOM_BYO` | Strict bool | **`true` across Modes A, B, and C** (`LIGHTNING_ADDRESS_AND_NIP57_ZAPS.md:141`, `models.rs:219`) | No | Strictly `"true"` or `"false"` (case-insensitive trimmed). Allowed to be `true` or `false` in all three modes so FOSS builds (`CR-P3-07`) cleanly retain BYO fallback in Mode C! |
| `PCA_LNURL_MIN_SENDABLE_MSATS` | `u64` | `1_000` (1 sat) | No | Valid base-10 `u64`, strictly `1_000 <= min <= 100_000_000_000` AND **`min % 1_000 == 0`** (whole-sat multiple!). |
| `PCA_LNURL_MAX_SENDABLE_MSATS` | `u64` | `10_000_000_000` (10M sats) | No | Valid base-10 `u64`, strictly `min <= max <= 100_000_000_000` (100M sats = 1 BTC) AND **`max % 1_000 == 0`** (whole-sat multiple!). |

### 4.2 Fail-Closed Boot Behavior, `run_startup_preflight` Parity & Pure Testability (`SEC-P4S6-SPEC-06`)

1. **Zero-Config Mode C Fallback (Unset-Only):** `parse_lnurl_env_config` returns `Ok(ParsedLnurlEnv { profile: None, min_sendable_msats: 1_000, max_sendable_msats: 10_000_000_000 })` **ONLY** when **ALL 9** `PCA_LNURL_*` variables are completely unset (`None`).
2. **Partial / Empty-Var Fail-Closed:** If **ANY** of the 9 `PCA_LNURL_*` variables is present (`Some(...)`) — **even if set to `""` or whitespace** — the parser activates strict mode and MUST fail closed (`ErrorCode::RelayFailClosedMisconfigured`) if ANY required variable is unset or empty/whitespace, or if any optional variable is set to an empty/invalid string!
3. **Dual Enforcement Inside `run_startup_preflight` (`services/relay-server/src/startup_preflight.rs`):**
   - Add `pub lnurl_min_sendable_msats: u64` and `pub lnurl_max_sendable_msats: u64` onto `RelayServerConfig` (with defaults `1_000` / `10_000_000_000` — keeping `CommunityLnurlProfileV1` NIP-11 JSON schema strictly backward-compatible with `#[serde(deny_unknown_fields)]`).
   - Inside `run_startup_preflight(&cfg, trace_id)`:
     1. Enforce `1_000 <= cfg.lnurl_min_sendable_msats <= cfg.lnurl_max_sendable_msats <= 100_000_000_000`, **`cfg.lnurl_min_sendable_msats % 1_000 == 0`**, and **`cfg.lnurl_max_sendable_msats % 1_000 == 0`** (even when `lnurl_profile` is `None` or constructed programmatically in Rust!).
     2. When `cfg.lnurl_profile` is `Some(ref lp)`:
        - Enforce `lp.authoritative_lnurl_nostr_pubkey != cfg.boot.owner_pubkey_hex64`.
        - In Mode A (`SelfHostedCommunityLnurl`): require `lp.zap_receipt_publisher_pubkey.is_some()`, enforce `pub_pk != cfg.boot.owner_pubkey_hex64`, AND **FORBID `lp.lnurl_domain == blossom_host`** (`RelayFailClosedMisconfigured`, preserving isolated media origin!).
        - In Mode B / C: reject `lp.zap_receipt_publisher_pubkey.is_some()`.
        - Validate via `validate_nip11_compliance(&nip11, trace_id)` (single source of truth!).
   - In `RelayAppState::upsert_member*` (`services/relay-server/src/ws_transport/mod.rs`), also reject inserting/updating any human `community_members` row whose `pubkey_hex64` collides with EITHER `lp.authoritative_lnurl_nostr_pubkey` OR `lp.zap_receipt_publisher_pubkey`!
   - Wire `ws_transport/mod.rs:well_known_lnurlp_handler` (`L3965-3966`) to read `state.config.lnurl_min_sendable_msats` and `state.config.lnurl_max_sendable_msats` directly!
4. **Pre-Bind Exit & Zero Raw Env Echo (`SEC-P4S6-SPEC-06`):** In `services/relay-server/src/main.rs`, invoke `parse_lnurl_env_config(|k| std::env::var(k).ok(), "boot")` **before** `init_sqlite_pool` and `TcpListener::bind`. On error, call `emit_boot_error(ErrorCode::RelayFailClosedMisconfigured, <static safe literal>)` and return `ExitCode::FAILURE` — **`emit_boot_error` MUST NEVER echo raw environment variable values to `stderr`** (preventing accidental credential/key leaks on operator typo!).
5. **Deterministic Unit Testing:** Implement `pub fn parse_lnurl_env_config<F: Fn(&str) -> Option<String>>(get_env: F, trace_id: &str) -> Result<ParsedLnurlEnv, DomainError>` in `services/relay-server/src/startup_preflight.rs` so tests inject a `BTreeMap` closure without mutating process-global `std::env`.

---

## 5. `CR-P4S5-09` — PostgreSQL `0001_initial_schema.sql` Full Verbatim Parity (`SEC-P4S6-SPEC-01`)

Create **`migrations/relay_postgres/0001_initial_schema.sql`** achieving **100% verbatim table, column, `NOT NULL`, `CHECK`-constraint, primary-key (including composite PK), and index-name parity** with live `migrations/relay_sqlite/0001_initial_schema.sql` (`L1-L81`), chaining seamlessly into live `migrations/relay_postgres/0002_handles_profiles_and_zaps.sql`:

### 5.1 Type & Constraint Mapping (SQLite `0001` → PostgreSQL `0001`)

| SQLite `0001` Construct | PostgreSQL `0001` Construct | Rationale |
| :--- | :--- | :--- |
| `PRAGMA journal_mode / synchronous / foreign_keys` | *(Omitted — PostgreSQL enforces MVCC & FKs natively)* | Zero SQLite-only syntax in Postgres migrations |
| `INTEGER` (unix timestamps, `size_bytes`, `seq`) | `BIGINT` | Matches live `relay_postgres/0002` (`BIGINT` timestamps, Y2038-safe) |
| `INTEGER` (`nostr_events.kind`) | `INTEGER` | Nostr kinds are `0..=65535` |
| `is_banned INTEGER NOT NULL DEFAULT 0` | `is_banned INTEGER NOT NULL DEFAULT 0 CHECK (is_banned IN (0, 1))` | Preserves 100% SQL literal `is_banned = 0` parity across shared queries while enforcing boolean domain in Postgres |
| `BLOB NOT NULL` (`blossom_blobs.payload`) | `BYTEA NOT NULL` | Standard PostgreSQL binary type |
| `TEXT` | `TEXT` | Identical |

### 5.2 Exact Authoritative DDL (`migrations/relay_postgres/0001_initial_schema.sql` — 100% Verbatim Parity with `migrations/relay_sqlite/0001_initial_schema.sql`)

```sql
-- Project_Communty_App — BYOR Community Relay & Embedded Blossom Initial Schema (ADR-0004, CR-P4S5-09)
-- Tier 1 Immutable Migration: Reversible Expand-and-Contract PostgreSQL baseline (`migrations/relay_postgres/`).
-- 100% table, column, NOT NULL, CHECK, composite PRIMARY KEY, and index parity with `migrations/relay_sqlite/0001_initial_schema.sql`.
-- ZERO private keys, ZERO NIP-42/NIP-98 ephemeral auth storage, ZERO uploader_pubkey on Class B-2 blobs!

-- 1. Admitted Community Member Roster, Roles & Merchant Delegation Pins (`NIP-43` `kind:13534` + Decision A1)
CREATE TABLE IF NOT EXISTS community_members (
    pubkey_hex64 TEXT PRIMARY KEY NOT NULL,
    roles_json TEXT NOT NULL,
    enrolled_cohorts_json TEXT NOT NULL DEFAULT '[]',
    pinned_payout_target TEXT,
    delegated_shop_pubkey TEXT,
    admitted_at_unix BIGINT NOT NULL,
    updated_at_unix BIGINT NOT NULL,
    is_banned INTEGER NOT NULL DEFAULT 0 CHECK (is_banned IN (0, 1))
);

-- 2. Stored Community Nostr Events (DB-level guard excludes ephemeral kind:22242 / kind:27235!)
CREATE TABLE IF NOT EXISTS nostr_events (
    id TEXT PRIMARY KEY NOT NULL,
    pubkey TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    kind INTEGER NOT NULL CHECK (kind NOT IN (22242, 27235)),
    tags_json TEXT NOT NULL,
    content TEXT NOT NULL,
    sig TEXT NOT NULL,
    channel_scope TEXT,
    expiration_unix BIGINT
);

CREATE INDEX IF NOT EXISTS idx_nostr_events_created ON nostr_events (created_at DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_nostr_events_kind ON nostr_events (kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nostr_events_scope ON nostr_events (channel_scope, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nostr_events_expiration ON nostr_events (expiration_unix);

-- 3. Embedded Blossom Hybrid Blob Metadata (Decision A3 + SEC-P2-002 + SEC-P3-01)
-- INVARIANT: uploader_pubkey MUST BE NULL for storage_class = 'B-2'!
CREATE TABLE IF NOT EXISTS blossom_blobs (
    sha256 TEXT PRIMARY KEY NOT NULL,
    storage_class TEXT NOT NULL CHECK (storage_class IN ('A', 'B-1', 'B-2')),
    mime TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    uploader_pubkey TEXT CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL),
    delete_token_hash TEXT,
    scan_status TEXT NOT NULL DEFAULT 'CLEAN' CHECK (scan_status IN ('CLEAN', 'QUARANTINED', 'MATCH_BLOCKED')),
    created_at_unix BIGINT NOT NULL,
    payload BYTEA NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blossom_class_created ON blossom_blobs (storage_class, created_at_unix);

-- 4. Permanent Blossom SHA-256 Deny-List (`BUD-09` / `INT-06` emergency purge)
CREATE TABLE IF NOT EXISTS blossom_denylist (
    sha256 TEXT PRIMARY KEY NOT NULL,
    reason_code TEXT NOT NULL,
    added_at_unix BIGINT NOT NULL
);

-- 5. Immutable Backup Purge Tombstone Ledger (`ADR-0004` §4.1 / `NEG-11` non-resurrection)
CREATE TABLE IF NOT EXISTS backup_tombstone_ledger (
    artifact_type TEXT NOT NULL CHECK (artifact_type IN ('event', 'blob')),
    artifact_id TEXT NOT NULL,
    purged_at_unix BIGINT NOT NULL,
    reason_code TEXT NOT NULL,
    PRIMARY KEY (artifact_type, artifact_id)
);

-- 6. SHA-256 Hash-Chained Moderation Audit Log (`INT-06` / `NEG-12`)
CREATE TABLE IF NOT EXISTS moderation_audit_log (
    seq BIGINT PRIMARY KEY NOT NULL,
    prev_hash TEXT NOT NULL,
    steward_pubkey TEXT NOT NULL,
    action TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    timestamp_unix BIGINT NOT NULL,
    entry_hash TEXT NOT NULL
);
```

### 5.3 Automated Parity Verification Test (`SEC-P4S6-SPEC-01`)
Add a deterministic test in `services/relay-server` verifying both `migrations/relay_sqlite/{0001_initial_schema.sql, 0002_handles_profiles_and_zaps.sql}` and `migrations/relay_postgres/{0001_initial_schema.sql, 0002_handles_profiles_and_zaps.sql}`:
- Exact identical set of all **9 live tables**:
  `{community_members, nostr_events, blossom_blobs, blossom_denylist, backup_tombstone_ledger, moderation_audit_log, community_handles, released_handle_cooldowns, zap_receipt_payments}`
- Exact identical set of all **9 live index names**:
  `{idx_nostr_events_created, idx_nostr_events_kind, idx_nostr_events_scope, idx_nostr_events_expiration, idx_blossom_class_created, idx_community_handles_confusable, idx_community_handles_pubkey, idx_released_cooldowns_confusable, idx_zap_receipt_payments_target}`
- Exact identical column-name lists for every table across SQLite and PostgreSQL (including `community_members.payout_target_updated_at_unix` added in `0002`), plus composite `PRIMARY KEY (artifact_type, artifact_id)` on `backup_tombstone_ledger`.
- PostgreSQL files contain ZERO SQLite-only syntax (`BLOB`, `AUTOINCREMENT`, `PRAGMA`) and MUST preserve `CHECK (kind NOT IN (22242, 27235))`, `CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL)`, `CHECK (is_banned IN (0, 1))`, `CHECK (size_bytes >= 0)`, and `CHECK (artifact_type IN ('event', 'blob'))`.

---

## 6. Pre-Live 2nd-Screen POS Read-Only Session Channel (Finetune R1 Condition, `SEC-P4S6-SPEC-05`, `SEC-P4S6-SPEC-10`)

### 6.1 Problem Closed
Previously, `AppRuntimeFacade.buildShareUrlForPosDisplay` (`apps/client_flutter/lib/application/app_runtime_facade.dart:272-299`) and `apps/client_flutter/lib/main.dart:11-41` embedded `inv=<bolt11>&sats=...&fiat=...&shop=...` directly in URL query strings, leaking live payment invoices into browser history, proxy logs, and `Referer` headers, and allowing trivial client-side `?inv=` substitution.

### 6.2 Relay Server Authenticated Read-Only Session API (`services/relay-server/src/ws_transport/mod.rs`, `SEC-P4S6-SPEC-05`)

Add a strictly **RAM-only, bounded, volatile** `PosDisplaySessionStore` AND a dedicated **`PosDisplayIpRateLimiter`** (`120 req/min` per IP, `<= 4_096` tracked IPs, loopback-only rightmost XFF via `extract_public_discovery_ip_key`, RAM-only) inside `RelayAppState` (**NEVER** persisted to SQLite/PostgreSQL — zero payment-invoice persistence on disk!).

**Global CORS & Cache-Hygiene Invariant (`SEC-P4S6-SPEC-05`):**
- **FORBID `Access-Control-Allow-Origin: *`** on ALL `/api/v1/pos-display/sessions*` endpoints (emit ZERO wildcard CORS header!).
- ALWAYS emit `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` on every response (including `200`, `201`, `204`, `400`, `403`, `404`, `429`).

#### Helper Role Predicate (`crates/core-types/src/models.rs`)
Add to `CommunityRole`:
```rust
#[must_use]
pub const fn can_manage_pos_display(self) -> bool {
    matches!(self, Self::VerifiedMerchant | Self::ShopManager | Self::CashierPos)
}
```

#### Endpoint 1 — `POST /api/v1/pos-display/sessions` (Create Read-Only Session)
- **Axum Route Body Limit:** Attach explicit `.layer(DefaultBodyLimit::max(4096))` (`4 KiB`) on this route!
- **Authentication & Replay Protection (Exact Live Signature):** Single-use `NIP-98` (`kind: 27235`) via existing 6-arg `authenticate_nip98_for_origin(&headers, &state, &state.relay_https_origin, "POST", "/api/v1/pos-display/sessions", Some(&sha256_hex(&body))).await` (enforces `±60s` clock skew, exact origin + path `u` tag, SHA-256 body binding, 120s replay cache, per-pubkey 60/min rate cap).
- **Authorization & Active Shop Delegation Verification (`SEC-P4S6-SPEC-05`):**
  - Authenticated active non-banned member whose roles satisfy `roles.iter().any(|r| r.can_manage_pos_display())` (else `403 Forbidden` with `ErrorCode::RelayMembershipDenied`).
  - Resolve authoritative `shop_pubkey`:
    - If caller holds `CommunityRole::VerifiedMerchant`: `shop_pubkey = caller_pk.clone()`.
    - Else (`ShopManager` or `CashierPos`): look up `delegated_shop_pubkey` on caller's `community_members` row AND verify `delegated_shop_pubkey` is `Some(shop_pk)` pointing to an **active, non-banned `CommunityRole::VerifiedMerchant`** in `community_members`! If missing, banned, or no longer `VerifiedMerchant`, fail closed with `403 Forbidden` (`ErrorCode::MerchantDelegationRevoked`).
  - Store **both `(creator_pubkey, shop_pubkey)`** in the RAM-only session record!
- **Request Schema (`#[serde(deny_unknown_fields)]`, `fiat_major: Option<u64>`):**
  ```json
  {
    "amount_sats": 12500,
    "invoice": "lnbc125u1...",
    "ttl_seconds": 300,
    "shop_name": "Mama Grace Groceries",
    "fiat_currency": "KES",
    "fiat_major": 1450
  }
  ```
- **Strict Server-Side Validation (`SEC-P4S6-SPEC-05`):**
  - `amount_sats`: `u64`, strictly `1..=100_000_000`.
  - `invoice`: non-empty, `<= 2048` bytes, ASCII graphic only, zero HTML/BiDi/control chars, MUST pass **EITHER**:
    1. **Mainnet BOLT11 BIP-173 Verification:** pure `core_protocol_engine::nip57::validate_mainnet_bolt11_amount_sats(&req.invoice, req.amount_sats, trace_id)?` verifying uniform ASCII case, full BIP-173 Bech32 checksum, mainnet `lnbc` HRP, whole-sat amount, AND exact **`decoded_sats == req.amount_sats`** — **HARD-REJECTING `lntb`, `lnbcrt`, amountless `lnbc`, non-whole-sat msat, bad checksum, or mismatched amount!**; **OR**
    2. **Strict Mainnet Spark Address:** matching `^spark1[02-9ac-hj-np-z]{6,200}$` (rejects free-form `spark:` URIs or testnet prefixes!).
  - `ttl_seconds`: optional `u64`, default `300`, strictly `1..=300` (hard ceiling `<= 300s`!).
  - `shop_name`: optional sanitized display label `<= 64` chars (zero `<`/`>`, zero BiDi/control chars, zero Zero-GPS, zero email/phone).
  - `fiat_currency`: optional 3 uppercase ASCII letters (`^[A-Z]{3}$`).
  - `fiat_major`: **`Option<u64>`**, strictly **`1..=100_000_000`** when `Some` (matches Dart `maxPosDisplayFiatMajor = 100000000`, zero string formatting ambiguity!).
- **Token Generation & Bounds:**
  - Draw 16 bytes (128 bits) from `EntropyPort` (`state.entropy`) → lowercase hex → `pos_<32lowerhex>` (exact 36 chars matching `^pos_[0-9a-f]{32}$`).
  - Evict expired entries via `state.clock.now_unix()`.
  - Enforce max `5` concurrent active sessions per `creator_pubkey` (evicting oldest session for the same creator on overflow) and global RAM ceiling `1_000` active sessions (`429 Too Many Requests` / `RelayRateLimited` if global cap remains full after expiry sweep).
- **Response (`201 Created`):**
  ```json
  {
    "token": "pos_a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "expires_at_unix": 1735689900
  }
  ```

#### Endpoint 2 — `GET /api/v1/pos-display/sessions/{token}` (Unauthenticated Read-Only 2nd-Screen Poll)
- **Dedicated IP Rate Limiter (`SEC-P4S6-SPEC-05`):** Enforce `state.pos_display_ip_limiter` (`PosDisplayIpRateLimiter`, `120` req/min per IP, bounded `<= 4_096` tracked IPs, loopback-only rightmost XFF via `extract_public_discovery_ip_key`, `429` on exceed).
- **Strict Format & Anti-Enumeration:** Validate `token` strictly matches `^pos_[0-9a-f]{32}$`. Any invalid token, missing token, expired token, OR revoked creator/shop returns the exact same **uniform `404 Not Found`** JSON `{ "error_code": "WALLET_INVOICE_EXPIRED" }` with `Cache-Control: no-store` (zero existence or revocation oracle!).
- **Live Revocation / Ban Re-Verification on `GET` (`SEC-P4S6-SPEC-05`):**
  - Before serving any session, re-verify in SQLite (`community_members`) that:
    1. `session.shop_pubkey` is still an active (`is_banned = 0`) `VerifiedMerchant`, AND
    2. `session.creator_pubkey` is still active (`is_banned = 0`) with `can_manage_pos_display()` (and if `creator_pubkey != shop_pubkey`, its `delegated_shop_pubkey` still equals `Some(session.shop_pubkey)`!).
  - If creator or shop was revoked or banned, immediately remove the session from RAM and return **uniform `404 Not Found`**!
- **Auto-Clear on Expiry / Settle:**
  - `now = state.clock.now_unix()`.
  - If `now >= session.expires_at_unix` → remove immediately from RAM store and return uniform `404`.
  - If `session.status == PosSessionStatus::Paid`: `invoice` is ALWAYS `null` (cleared on settle so a paid QR can NEVER be re-scanned!); auto-evicts `15s` after `settled_at_unix`.
- **Response (`200 OK`, ZERO `Access-Control-Allow-Origin: *`!):**
  ```json
  {
    "status": "pending",
    "amount_sats": 12500,
    "invoice": "lnbc125u1...",
    "expires_at_unix": 1735689900,
    "shop_name": "Mama Grace Groceries",
    "fiat_currency": "KES",
    "fiat_major": 1450
  }
  ```
  **Strict Non-PII Guarantee:** Response MUST NEVER include `creator_pubkey`, `shop_pubkey`, shop balance, staff names/pubkeys, Spend PIN state, or transaction history.

#### Endpoint 3 — `POST /api/v1/pos-display/sessions/{token}/settle` & `DELETE /api/v1/pos-display/sessions/{token}`
- **Auth & Ownership Isolation (`SEC-P4S6-SPEC-05`):**
  - Single-use `NIP-98` via exact live 6-arg `authenticate_nip98_for_origin(&headers, &state, &state.relay_https_origin, method, &expected_path, body_sha_opt).await` (with `DefaultBodyLimit::max(4096)`).
  - Validate `token` matches `^pos_[0-9a-f]{32}$` (otherwise uniform `404`).
  - Allow mutation **STRICTLY** when:
    - `caller_pk == session.creator_pubkey` (with active non-banned POS permission / active delegation), **OR**
    - `caller_pk == session.shop_pubkey` AND caller is active non-banned `CommunityRole::VerifiedMerchant` (allowing the shop owner to settle or immediately terminate a cashier's counter display!).
  - For ANY unauthorized caller, missing token, or expired token: return **uniform `404 Not Found`** (`{ "error_code": "WALLET_INVOICE_EXPIRED" }`) — **NEVER `403`** (zero cross-shop token-existence oracle!).
- **`settle` (`200 OK`):** Transitions `status` → `"paid"`, immediately zeroes & clears `invoice = None`, sets `settled_at_unix = Some(now)`, caps `expires_at_unix = min(expires_at_unix, now + 15)`.
- **`DELETE` (`204 No Content`):** Immediately deletes & zeroizes session from RAM store.

### 6.3 R3.3 Redaction Extension (`crates/core-redaction/src/lib.rs`, `SEC-P4S6-SPEC-10`)

Align strictly with live `crates/core-redaction/src/lib.rs` (`REDACTED_TOKEN = "<REDACTED_R3_3>"` at `L15`, `classify_forbidden_key` at `L70`, `scrub_text_value` at `L237`):
1. In `classify_forbidden_key(key: &str)` under `RedactionClass::InviteOrPosPairingCode` (`L125-138`): add **`"pos_display_token"`**, **`"pos_session_token"`**, and **`"pos_display_url"`**!
2. In `scrub_text_value(value: &str)` under `RedactionClass::InviteOrPosPairingCode` (`L294-304`): add **`contains_hex_prefixed_token(&lower, "pos_", 16)`** (linear-time, ReDoS-immune, catching 128-bit `pos_<32hex>` tokens standalone, in JSON, or inside `?pos_display=pos_...` URLs and scrubbing to canonical **`REDACTED_TOKEN` (`"<REDACTED_R3_3>"`)** while avoiding false positives on normal English words!).

### 6.4 Flutter Web & Facade Migration (`0` New Pub Packages, `SEC-P4S6-SPEC-05`)

1. **Strict Token Generation & URL Share Format (`apps/client_flutter/lib/application/app_runtime_facade.dart:260-299`):**
   - Tighten `AppRuntimeFacade.generateReadOnlyPosDisplayToken()` to return **`'pos_${hex.toString()}'`** (exact `^pos_[0-9a-f]{32}$`!).
   - `buildShareUrlForPosDisplay(state, {baseOrigin})` MUST validate `RegExp(r'^pos_[0-9a-f]{32}$').hasMatch(state.displayToken)` and return strictly **`$normalizedOrigin/?pos_display=${state.displayToken}`** — ZERO `inv=`, `sats=`, `fiat=`, `currency=`, or `shop=` query parameters!
2. **Tier-2 Read-Only Client (`apps/client_flutter/lib/application/pos_display_session_client.dart`):**
   - Define `abstract class PosDisplaySessionClient` with `Future<PosDisplaySessionSnapshot?> fetchSession(String token)` (`null` on `404`/expired) and `PosDisplaySessionSnapshot { status, amountSats, invoice, expiresAtUnix, shopName, fiatCurrency, int? fiatMajor }`.
   - Provide **zero-pub-package** platform implementations via conditional Dart imports:
     - `InMemoryPosDisplaySessionClient` (default for `FakeAppRuntimeFacade` & offline `flutter test --no-pub` — 100% deterministic, zero network calls).
     - `pos_display_session_client_io.dart` (`dart:io` `HttpClient` with `followRedirects = false`, `5s` timeout, `<= 4 KiB` read cap).
     - `pos_display_session_client_web.dart` (minimal `dart:js_interop` `@JS('fetch')` executing **strictly same-origin relative GET `'/api/v1/pos-display/sessions/$token'`** with `cache: 'no-store'`, `credentials: 'omit'`, `redirect: 'error'`, `<= 4 KiB` cap — 100% compliant with `apps/client_flutter/web/index.html:8` `connect-src 'self' wss:` with ZERO CSP relaxation!).
3. **`apps/client_flutter/lib/main.dart:11-41`:**
   - Parse ONLY `Uri.base.queryParameters['pos_display']` strictly matching `^pos_[0-9a-f]{32}$`.
   - Explicitly **IGNORE** any legacy `inv`, `sats`, `fiat`, `currency`, or `shop` query parameters so crafted `?pos_display=...&inv=lnbc_attacker...` URLs can NEVER inject an invoice or amount!
4. **`CustomerPosDisplayScreen.readOnlyFromToken` (`apps/client_flutter/lib/presentation/screens/customer_pos_display_screen.dart`):**
   - Tighten `_validTokenPattern` (`L92`) strictly to **`RegExp(r'^pos_[0-9a-f]{32}$')`**!
   - Remove URL-query `initialInvoice` / `initialAmountSats` injection; load state strictly via `PosDisplaySessionClient.fetchSession(displayToken)` (or in-app same-device mirror stream when launched directly from Merchant POS).
   - **Preserve Client-Side Invoice Integrity Defense-in-Depth (`SEC-P4S6-SPEC-05`):** On every fetched `PosDisplaySessionSnapshot` with non-null `invoice`, ALWAYS run **`decodeMainnetBolt11Sats(snapshot.invoice!) == snapshot.amountSats`** (OR `_validMainnetSparkPattern.hasMatch(snapshot.invoice!)` with `1 <= snapshot.amountSats <= maxPosDisplaySats`) before rendering any QR code — failing closed to idle/error if a compromised server ever returns a tampered or amount-mismatched invoice!
   - Auto-clear QR immediately upon `status == 'paid'` or `null` (`404`/expired), maintaining strict Tier-3 & `DAG-04` read-only isolation.

---

## 7. Complete Blast-Radius Tier 1 / Tier 2 / Tier 3 File Map & Verification Matrix

Verified directly against `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md` §4, `.agents/hooks/guard.mjs:78-192`, and `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md` (**fail-closed Default-Deny Tier 1** for any unmapped path!).

### 7.1 Tier 1 — Immutable / Security-Critical (`HITL_REQUIRED` Always!)

Human Operator explicit HITL approval is mandatory BEFORE editing any path below:

| File Path | Guard Rule Match | Closure Item(s) | Exact Change Summary |
| :--- | :--- | :--- | :--- |
| `crates/core-types/src/error.rs` | `crates/core-types/**` | `SEC-P4S5-CODE-06 (c)` | Add `ErrorCode::WalletLnurlSsrfBlocked` (`"WALLET_LNURL_SSRF_BLOCKED"`) |
| `crates/core-types/src/models.rs` | `crates/core-types/**` | `SEC-P4S5-CODE-06 (a)`, POS Session | Add `CommunityRole::can_manage_pos_display()`; implement `Default` (`Personal`) on `ProfileSlot` |
| `crates/core-ports/src/domain.rs` | `crates/core-ports/**` | `SEC-P4S5-CODE-06 (c)` | Add `LnurlHttpResponse` & `LnurlHttpClientPort` sub-port under #6 `WalletPaymentPort` |
| `crates/core-ports/src/lib.rs` | `crates/core-ports/**` | `SEC-P4S5-CODE-06 (c)` | Re-export `LnurlHttpClientPort`, `LnurlHttpResponse` |
| `crates/core-redaction/src/lib.rs` | `crates/core-redaction/**` | POS Session (`SEC-P4S6-SPEC-10`) | Add `"pos_display_token"`, `"pos_session_token"`, `"pos_display_url"` to `classify_forbidden_key` & `contains_hex_prefixed_token(&lower, "pos_", 16)` to `scrub_text_value` (`REDACTED_TOKEN = "<REDACTED_R3_3>"`) |
| `crates/core-protocol-engine/src/ssrf.rs` *(new)* | `crates/core-protocol-engine/**` | `SEC-P4S5-CODE-06 (c)` (`SEC-P4S6-SPEC-09`) | Canonical zero-I/O SSRF URL + public FQDN (incl. `.onion`/`.corp`/`.intranet`) + global-unicast IPv4/IPv6 CIDR (incl. RFC 9637 `3fff::/20`) validator with parameterized `ErrorCode` |
| `crates/core-protocol-engine/src/handles_and_profiles.rs` | `crates/core-protocol-engine/**` | `SEC-P4S6-SPEC-09` | Delegate `is_valid_public_fqdn` to `ssrf::is_valid_public_fqdn` (single source of truth) |
| `crates/core-protocol-engine/src/lib.rs` | `crates/core-protocol-engine/**` | `SEC-P4S5-CODE-06 (a)(b)(c)` | Export `ssrf` module, `validate_public_zap_request_9734`, `validate_mainnet_bolt11_amount_sats`, `evaluate_customer_payout_pin`, `classify_and_hash_payout_target_v1` |
| `crates/core-protocol-engine/src/nip57.rs` | `crates/core-protocol-engine/**` | `SEC-P4S5-CODE-06 (a)`, POS Session | Add `validate_public_zap_request_9734` (`SEC-P4S6-SPEC-08`) and `validate_mainnet_bolt11_amount_sats` (`SEC-P4S6-SPEC-05`) |
| `crates/core-protocol-engine/src/commerce.rs` | `crates/core-protocol-engine/**` | `SEC-P4S5-CODE-06 (b)` (`SEC-P4S6-SPEC-04`) | Add `PayoutTargetClass`, `MerchantPayoutPinRecord`, `classify_and_hash_payout_target_v1`, `decode_and_verify_payout_pin_record`, `evaluate_customer_payout_pin` |
| `crates/adapter-push-allowlist/src/lib.rs` | `crates/adapter-push-allowlist/**` | `SEC-P4S5-CODE-06 (c)` (`SEC-P4S6-SPEC-09`) | Delegate IP/CIDR checks to canonical `core_protocol_engine::ssrf` parameterized with `ErrorCode::PushSsrfBlocked` |
| `crates/adapter-wallet-spark/Cargo.toml` | `**/Cargo.toml` | `SEC-P4S5-CODE-06 (c)` | Wire already-locked `tokio`/`hyper`/`hyper-util`/`http`/`http-body-util`/`bytes`/`url` + opt-in feature stubs (`live-tls`, `live-spark-sdk`) — **`0` new crates in `Cargo.lock`!** |
| `crates/adapter-wallet-spark/src/lnurl_http.rs` *(new)* | `crates/adapter-wallet-spark/**` | `SEC-P4S5-CODE-06 (c)` (`SEC-P4S6-SPEC-09`) | `DnsResolver`, `PinnedTlsConnector`, `PinnedLnurlHttpsClient` (`max_buf_size(16 KiB)`, HTTP 200 + `application/json*`, panic-free sync/async bridge), `fetch_lnurl_pay_metadata`, `fetch_lnurl_callback_invoice`, `#[cfg(test)]`-only `LoopbackTestConnector` & loopback `hyper` tests |
| `crates/adapter-wallet-spark/src/lib.rs` | `crates/adapter-wallet-spark/**` | `SEC-P4S5-CODE-06 (c)` | Export `lnurl_http` module & opt-in live Spark SDK seam doc |
| `crates/adapter-relay-sync/Cargo.toml` | `**/Cargo.toml` | `SEC-P4S5-CODE-06 (c)` | Declare opt-in `live-relay-tls` Cargo feature stub (`default = []`, `0` new crates in `Cargo.lock`) |
| `crates/app-runtime/Cargo.toml` | `**/Cargo.toml` | `SEC-P4S5-CODE-06 (a)(c)` | Enable `percent-encoding` / `form_urlencoded` (already in `Cargo.lock`) if needed for LNURL callback encoding |
| `crates/app-runtime/src/lib.rs` & `crates/app-runtime/src/queries/mod.rs` | `crates/app-runtime/**` | `SEC-P4S5-CODE-06 (a)(b)` (`SEC-P4S6-SPEC-02..04,08,11`) | `RuntimeCommand::SendNip57Zap` (`ProfileSlot`, `origin_scope`, `confirmed_target_sha256`), `ExecuteSendPayment` anti-swap fields, volatile `pending_payout_confirmations` (120s TTL, constant-time, single-use `.remove()`) & pre-HTTP `recent_zap_attempts` (120s), `persistence` (preserved on `wipe_all_volatile_state`) & `lnurl_client` injection (`new_with_ports`), `sign_and_validate_egress_event_for_slot` + `wallet_for_slot`, optional `CommunityStateDto.authoritative_lnurl_nostr_pubkey`, redacted `Debug`, full zeroization |
| `services/relay-server/src/startup_preflight.rs` | `services/relay-server/src/startup_preflight.rs` | `SEC-P4S5-CODE-06 (d)` (`SEC-P4S6-SPEC-06`) | Pure `parse_lnurl_env_config` fail-closed parser + `run_startup_preflight` whole-sat bounds & Mode A `lnurl_domain != blossom_host` checks + unit tests |
| `services/relay-server/src/main.rs` | **Unmapped → Default-Deny Tier 1** | `SEC-P4S5-CODE-06 (d)` (`SEC-P4S6-SPEC-06`) | Boot-time `parse_lnurl_env_config` (exit non-zero before bind on misconfig; zero raw env values echoed in `emit_boot_error`) |
| `migrations/relay_postgres/0001_initial_schema.sql` *(new)* | `migrations/**` | `CR-P4S5-09` (`SEC-P4S6-SPEC-01`) | Complete verbatim PostgreSQL `0001` initial schema parity with SQLite `0001` |
| `apps/client_flutter/lib/main.dart` | **Unmapped → Default-Deny Tier 1** | POS Session (`SEC-P4S6-SPEC-05`) | Parse strictly `?pos_display=pos_<32hex>`; ignore legacy `inv=`/`sats=`/`fiat=`/`currency=`/`shop=` params |
| `justfile` | **Tier 1 Build/CI Gate** (`SEC-P4S6-SPEC-07`) | `QA-FT2-06` & Ops CI Spec | Upgrade `check-prod-ffi-exports` to `scripts/check_prod_ffi_exports.mjs` (17 prod / 0 test), add `check-governance` and `verify-web-build-sri` (`docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md` §2.4) |
| `.github/workflows/ci.yml` *(new)* | `.github/workflows/**` (`SEC-P4S6-SPEC-07`) | Pillar R3.5 Ops CI Spec | 3-job portable CI pipeline (`contents: read`, 100% 40-char commit-SHA pinned, 0 secrets, `SQLX_OFFLINE=true`, 3× Rust + 3× Flutter flake gates per `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md` §1.3) |
| `scripts/check_prod_ffi_exports.mjs`, `scripts/check_prod_ffi_exports.test.mjs`, `scripts/check_governance_ci.mjs`, `scripts/verify_web_sri_and_csp.mjs` *(new)* | **Unmapped `scripts/**` → Default-Deny Tier 1** (`SEC-P4S6-SPEC-07`) | `QA-FT2-06` & Ops CI Spec | Zero-dependency Node ESM cross-platform PE32+/ELF/Mach-O 17-export table parser + tests, portable governance/DAG-03/secret/SHA-pin check, and offline Web SHA-384 SRI & CSP verifier |
| `tests/neg_suites/tests/slice6_live_boundaries_and_r3.rs` *(new)* | `tests/neg_suites/**` | All Slice 6 closures | End-to-end negative security suite (`NEG-15`..`NEG-18`: Shop vs Personal slot vault/wallet/PIN isolation, Mode B/C restricted-channel comment strip, `origin_scope` cross-scope block, target-bound single-use 72h anti-swap + replay/TOCTOU/restart/BOLT11 separation, SSRF/IPv6 `3fff::/20`/`.onion`/redirect/200+JSON/32KiB/timeout, relay LNURL env fail-closed, 9-table Postgres parity, POS session BOLT11/delegation/revocation/uniform-404/CORS/redaction) |
| `apps/client_flutter/test/**` | **Unmapped → Default-Deny Tier 1** | `SEC-P4S5-CODE-06 (a)(b)`, POS Session | Widget & facade tests for Profile/Post `sendNip57Zap`, target-bound 72h confirmation modal clearing on recipient change, and token-only `?pos_display=pos_<32hex>` ignoring `?inv=` + client-side BOLT11 check |

### 7.2 Tier 2 — Core Domain & Application Facades (`<= 8` files / `<= 300` LOC per automated PR; HITL when bundled with Tier 1)

| File Path | Guard Rule Match | Closure Item(s) | Exact Change Summary |
| :--- | :--- | :--- | :--- |
| `crates/adapter-relay-sync/src/lib.rs` | `crates/adapter-relay-sync/**` | `SEC-P4S5-CODE-06 (c)` | Gate opt-in `live-relay-tls` seam (`Cargo.toml` manifest counted under Tier 1 in §7.1) |
| `crates/test-doubles/src/lib.rs` | `crates/test-doubles/**` | `SEC-P4S5-CODE-06 (a)(c)` | Add deterministic `MockLnurlHttpClient` running real `core_protocol_engine::ssrf` + HTTP 200/JSON/32KiB/0-redirect checks |
| `services/relay-server/src/ws_transport/mod.rs` | `services/relay-server/src/ws_transport/**` | `SEC-P4S5-CODE-06 (d)`, POS Session (`SEC-P4S6-SPEC-05`, `06`), `CR-P4S5-09` | Wire `lnurl_min_sendable_msats`/`lnurl_max_sendable_msats`; forbid member collision with LNURL pubkeys; add `PosDisplaySessionStore` + dedicated `PosDisplayIpRateLimiter` (`120/min`, `<= 4_096` IPs) + `POST/GET/settle/DELETE /api/v1/pos-display/sessions` (`DefaultBodyLimit::max(4096)`, BOLT11/Spark validation, active delegation & `GET` revocation check, uniform `404`, zero wildcard CORS) + 9-table SQLite/Postgres parity test |
| `apps/client_flutter/lib/application/app_runtime_facade.dart` | `apps/client_flutter/lib/application/**` | `SEC-P4S5-CODE-06 (a)(b)`, POS Session | Add `sendNip57Zap`, `executeSendPayment` target-bound `confirmedTargetSha256`, `WalletOperationResult.pendingConfirmTargetSha256`, `pos_<32hex>` `generateReadOnlyPosDisplayToken`, token-only `buildShareUrlForPosDisplay` |
| `apps/client_flutter/lib/application/rust_ffi_runtime_facade.dart` | `apps/client_flutter/lib/application/**` | `SEC-P4S5-CODE-06 (a)(b)` | Dispatch `send_nip57_zap` & extended `execute_send_payment` over `pca_runtime_dispatch_json`; parse `confirm_target_sha256=<64hex>`; route Post zaps via `sendNip57Zap` |
| `apps/client_flutter/lib/application/pos_display_session_client.dart` *(+ `_io.dart`, `_web.dart`, `_stub.dart`)* *(new)* | `apps/client_flutter/lib/application/**` | POS Session (`SEC-P4S6-SPEC-05`) | Injectable read-only `PosDisplaySessionClient` (`0` pub packages; `InMemoryPosDisplaySessionClient` for offline tests; same-origin relative `'/api/v1/pos-display/sessions/$token'` on Web) |

### 7.3 Tier 3 — Presentation UI (`<= 5` files / `<= 150` LOC per automated PR; zero `dart:ffi`/`dart:io`)

| File Path | Guard Rule Match | Closure Item(s) | Exact Change Summary |
| :--- | :--- | :--- | :--- |
| `apps/client_flutter/lib/presentation/screens/bitcoin_amount_sheet.dart` | `apps/client_flutter/lib/presentation/**` | `SEC-P4S5-CODE-06 (a)(b)` (`SEC-P4S6-SPEC-04`) | Route `profileZap` to `sendNip57Zap`; pass `merchantPubkey` + target-bound `_confirmedTargetSha256` (cleared immediately on recipient change & post-submit); render blocking 72h confirmation UI on `WALLET_PAYOUT_TARGET_RECENTLY_CHANGED` |
| `apps/client_flutter/lib/presentation/screens/public_profile_sheet.dart` | `apps/client_flutter/lib/presentation/**` | `SEC-P4S5-CODE-06 (a)(b)` | Pass `recipientPubkey`, `zapScope`, and `zapOriginScope` into `showBitcoinAmountSheet(mode: profileZap)` |
| `apps/client_flutter/lib/presentation/app_shell.dart` | `apps/client_flutter/lib/presentation/**` | `SEC-P4S5-CODE-06 (a)(b)` | Route Townsquare Post Zap through `facade.sendNip57Zap` + target-bound 72h confirmation modal |
| `apps/client_flutter/lib/presentation/screens/customer_pos_display_screen.dart` | `apps/client_flutter/lib/presentation/**` | POS Session (`SEC-P4S6-SPEC-05`) | Tighten `_validTokenPattern` to `^pos_[0-9a-f]{32}$`; read-only token fetch via `PosDisplaySessionClient`; remove URL-injected `initialInvoice`; preserve client-side `decodeMainnetBolt11Sats(snapshot.invoice) == snapshot.amountSats` check; immediate QR clear on `"paid"`/`404` |

### 7.4 Explicitly Untouched Immutable Paths
- `.agents/rules/**`, `.agents/agents/**`, `.agents/hooks/**`, `.agents/hooks.json` — **ZERO edits**.
- `Cargo.lock`, `deny.toml` *(unless first live CI `cargo-deny` run surfaces a benign OSI transitive license requiring separate Human-approved Tier-1 sign-off per `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md` §1.4.B)*, `apps/client_flutter/pubspec.yaml`, `apps/client_flutter/pubspec.lock` — **ZERO edits** (verifies 0 new external crates and 0 new Dart packages!).
- `crates/core-custody/**` — **ZERO edits** (reuses existing audited BIP-340 signing & verification).

### 7.5 Mandatory Phase 4 Slice 6 Verification Gate Criteria

Before Slice 6 sign-off (and subsequent Phase 4 → Phase 5 Exit Gate):
1. **Zero-Flake Offline R3 Gate (`3×` consecutive passes):** `just verify-r3-gate` + `just check-governance` (`cargo test --workspace --offline`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `just check-zero-lopdf`, genuine PE/ELF/Mach-O 17-prod/0-test `just check-prod-ffi-exports`, `flutter analyze`, `flutter test --no-pub`, offline Web SRI/CSP gate) MUST pass 3 consecutive times with zero network calls and zero flakes.
2. **Independent Verification (`author != verifier`):** Post-implementation parallel review by `security-auditor` (closing `SEC-P4S5-CODE-06 (a)`–`(d)` and verifying all `SEC-P4S6-SPEC-01`..`11` closures), `qa-strategist` (verifying deterministic coverage, Synthetic R3 Dry-Run, & 3× zero-flake), `code-reviewer` (closing `CR-P4S5-09` & DAG/zeroize/redaction audit), and `deploy-ops` (verifying `.github/workflows/ci.yml`, `justfile`, `scripts/**`, relay boot env vars, Postgres `0001`+`0002` migration chain, and live-feature ops runbook readiness).
3. **Human Operator Tier-1 HITL Sign-Off:** Required prior to writing any Tier-1 file listed in §7.1.
