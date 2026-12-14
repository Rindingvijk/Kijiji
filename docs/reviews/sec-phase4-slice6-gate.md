# Phase 4 Slice 6 — Independent Security Gate Audit (`security-auditor`)

- **Verifier Role:** `security-auditor` (strictly read-only independent audit; `author != verifier`)
- **Date:** `2026-12-14`
- **Final Security Gate Verdict:** **`PASS`** (`0 Critical`, `0 High`, `0 Medium`; `3/4` post-code Low defense-in-depth notes closed in delta remediation; `1` benign Low note `SEC-P4S6-CODE-04` tracked for optional Phase 5 hardening)
- **Specs & Prior Conditions Closed:**
  - `SEC-P4S5-CODE-06 (a)–(d)` (from `docs/reviews/sec-phase4-slice5-gate.md`) — **ALL CLOSED**
  - `CR-P4S5-09` (PostgreSQL `0001_initial_schema.sql` verbatim parity) — **CLOSED**
  - `SEC-P4S6-SPEC-01`..`11` (from Pre-Code Contract Gate) — **ALL CLOSED**
  - Synthetic R3 Dry-Run (`BUG-DRYRUN-0002` & `BUG-DRYRUN-0003`) — **FORMALLY ACKNOWLEDGED & SIGNED OFF (`PASS`)**

---

## 1. Security Control Closure Summary

| Control / Finding | Outcome | Direct Verified Evidence (`file:line`) |
|---|---|---|
| **`SEC-P4S5-CODE-06 (a)` (`SendNip57Zap`)** | **CLOSED** | `crates/app-runtime/src/lib.rs:190-200,497-553,1535-1600,2837-3254`; `crates/app-runtime/src/security/mod.rs:312-467`; `crates/core-protocol-engine/src/nip57.rs:769-1059`; `apps/client_flutter/lib/application/{app_runtime_facade,rust_ffi_runtime_facade}.dart`; `apps/client_flutter/lib/presentation/{app_shell,screens/bitcoin_amount_sheet,screens/public_profile_sheet}.dart`; `tests/neg_suites/tests/slice6_live_boundaries_and_r3.rs:217-585` (`NEG-15`) |
| **`SEC-P4S5-CODE-06 (b)` (Persistent 72h Anti-Swap)** | **CLOSED** | `crates/core-protocol-engine/src/commerce.rs:1-608` (unified `lud16`/`https` `SHA-256("pca:payout-target:v1:")`, ephemeral BOLT11 separation); `crates/app-runtime/src/lib.rs:830-834,896-907,3333-3554` (constant-time `confirmed_target_sha256`, `120s` TTL, atomic `.remove()`, durable native pin across `wipe_all_volatile_state()`, forced RAM-only on Web); `NEG-16` (`L591-878`) |
| **`SEC-P4S5-CODE-06 (c)` (SSRF-Pinned HTTPS LNURL)** | **CLOSED** | `crates/core-protocol-engine/src/ssrf.rs:1-557` (`.onion`/`.corp`/`.intranet`, `3fff::/20`, mixed RRset fail-closed); `crates/adapter-push-allowlist/src/lib.rs`; `crates/adapter-wallet-spark/src/lnurl_http.rs:246-664` (`0` redirects, `<=16 KiB` headers, `<=32 KiB` streaming cap, `5s` deadline + `rt.shutdown_background()`, strict HTTP/1.1 chunked parser, `DisabledLiveTlsConnector`, `#[cfg(test)]`-only `LoopbackTestConnector`, zero attacker `reason` echo); `NEG-17` (`L950-1230`) |
| **`SEC-P4S5-CODE-06 (d)` (`relay-server` Env Boot) & `CR-P4S5-09`** | **CLOSED** | `services/relay-server/src/{startup_preflight.rs,main.rs}` (pre-DB/pre-bind fail-closed, static `&'static str` `emit_boot_error`, case-insensitive `:memory:`/`mode=memory` ban, Mode A Blossom isolation, LNURL pubkey non-collision); `migrations/relay_postgres/0001_initial_schema.sql` verbatim 9-table/9-index parity |
| **2nd-Screen POS Session Channel & R3.3 Redaction** | **CLOSED** | `services/relay-server/src/ws_transport/mod.rs:964,1410-1436,3800-5330` (`r.is_merchant_staff()` on delegated staff, 6-arg NIP-98 + `4096` body limit, BIP-173 BOLT11 exact `amount_sats` / `spark1...`, live revocation on `GET`, uniform `404`, zero wildcard CORS, `PosDisplayIpRateLimiter`); `apps/client_flutter/lib/{main.dart,application/pos_display_session_client*.dart,presentation/screens/customer_pos_display_screen.dart}` (`4 KiB` cap, Web `controller.abort()`, IO zero-drain, `^pos_[0-9a-f]{32}$`, legacy `?inv=` ignored); `crates/core-redaction/src/lib.rs:132-134,305,894-957`; `NEG-18` (`L1532-2233`) |
| **CI Supply Chain, Export Parser & Governance** | **CLOSED** | `.github/workflows/ci.yml` (all 7 40-char Action SHAs independently verified upstream incl. `subosito/flutter-action@65e5822...` `v2.24.0`, `contents: read`, `0` secrets); `scripts/check_prod_ffi_exports.mjs` (17 prod / 0 test PE32+/ELF/Mach-O non-BSS parser); `scripts/check_governance_ci.mjs` (quoted YAML + flow-style `permissions:` + `secrets[` + full `DAG-03`); `scripts/verify_web_sri_and_csp.mjs` |

---

## 2. Formal R3 Dry-Run Security Acknowledgment (`BUG-DRYRUN-0002` & `BUG-DRYRUN-0003`)
- **`BUG-DRYRUN-0002` (Tier-1 & Default-Deny Mechanical Block — `GC4-09`):** Verified directly against `.agents/hooks/guard.mjs:78-192,315-333` — Tier-1 wallet (`crates/adapter-wallet-spark/src/lib.rs`) and unmapped test/script paths mechanically return `{"decision":"deny"}` under `PCA_AUTONOMOUS_R3=1`; `bugfix-triage` blocks autonomous dispatch and escalates to `security-auditor` + Human Operator. **SIGNED OFF (`PASS`).**
- **`BUG-DRYRUN-0003` (Unredacted PII Breach Halt — `GC4-06`, `GC4-09`):** Formally acknowledged `bugfix-triage` `HALTED_UNREDACTED_PII_DETECTED` escalation on synthetic decoys (Classes 3, 11, 14). Verified `crates/core-redaction/src/lib.rs` scrubs to `<REDACTED_R3_3>` and latches `TELEMETRY_REDACTION_HALT` (`ErrorCode::TelemetryRedactionBreach`) with zero real credentials/PII used. **SIGNED OFF (`PASS`).**

## 3. Residual Phase 5 Hardening Note (Non-Blocking)
- `SEC-P4S6-CODE-04` (Low): Optionally extend `scripts/verify_web_sri_and_csp.mjs:117-152` to explicitly reject `*`/`http:`/`https:` if ever added to optional CSP directives (`font-src`/`style-src`/`img-src`) in future edits.
- **Final Verdict:** **`PASS`**.
