## Structured Artifact Handoff — Phase 3 Exit Gate Security Re-Verification (`SEC-P3-01`–`SEC-P3-05`)

- **Role:** `security-auditor` (strictly read-only; `0` files written)
- **Exit Status / Phase 3 Security Gate Verdict:** **`PASS`** (`0` Critical, `0` High, `0` Medium findings remaining; all 5 tracked Phase 3 findings `SEC-P3-01`–`SEC-P3-05` verified closed)
- **Next Role:** `coordinator` -> **Human Operator** for Phase 3 ADR acceptance sign-off

---

### (a) Scope & Target Paths Audited
1. `docs/adr/ADR-0002-client-platform-and-shared-core.md`
2. `docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md`
3. `docs/adr/ADR-0004-community-relay-and-blossom-stack.md`
4. `docs/adr/ADR-0005-supporting-services-push-scanning-and-cicd.md`
5. `docs/architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md`
6. `docs/ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md`
7. `docs/design/PHASE_1_UX_AND_FLOWS.md` (§6.2, §6.6, §6.9)

---

### (b) Direct Observations (`file:line` Verification)

| Finding | Status | Direct `file:line` Evidence |
|---|---|---|
| **`SEC-P3-01`**<br>*(Class B-2 Homework zero-correlation deletion + 90d TTL + canonical quotas)* | **CLOSED** | • **`ADR-0004:29,78-88,105,121`:** Replaces pubkey-matched `NIP-09` blob deletion with `delete_token_hash = SHA256(random_256bit_token)` (`EntropyPort`, constant-time compare on `30d` post-`"PASS"` / learner self-delete) preserving `uploader_pubkey: null`; locks `HOMEWORK_CLASS_B2_HARD_TTL_DAYS = 90` server GC backstop; defines all 5 canonical `HOMEWORK_*` quotas (`2 MB` target/`5 MB` cap photo, `5 MB` audio `~20 min` @ `<= 32 kbps`, `3` attachments `<= 7 MB`, `25 MB` active cap, `5/24h`).<br>• **`PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md:32,230-245,344`:** Matched **1:1** across all 7 quota/TTL constants, `delete_token_hash`, `90d` GC backstop, and `uploader_pubkey: null`.<br>• **`BOUNDED_CONTEXTS_AND_TIER_MAP.md:28,125,135,140`:** Aligned across `BC-05`, `core-types`, `adapter-blossom-security`, and `adapter-blossom-cache`. |
| **`SEC-P3-02`**<br>*(Canonical 3-field `INT-02` blind push + Tier-1 UnifiedPush SSRF guard + `NEG-12`)* | **CLOSED** | • **`ADR-0005:29,39,55,74,76,83`:** Restores exact 3-field `INT-02` schema `{"type":"wake","wake_id":"<opaque_uuid>","issued_at_bucket":<unix_minute>}` (`0` `community_hash`/bodies/amounts/names/IPs); binds **Tier-1 `crates/adapter-push-allowlist`** outbound UnifiedPush SSRF guard (`https://`-only, post-DNS dial-time block on RFC1918, loopback, link-local, IPv6 ULA `fc00::/7`, cloud metadata `169.254.169.254`, `max_redirects = 0`, port `443` default) and requires `NEG-12` SSRF negative tests (incl. DNS rebinding & redirects with `0` outbound dials).<br>• **`BOUNDED_CONTEXTS_AND_TIER_MAP.md:31,62,136,164,200,214` & `Ops Eval:141,172-173`:** Fully synchronized. |
| **`SEC-P3-03`**<br>*(Both `lopdf` & `qpdf` inside jailed `--network=none` worker; `0` PDF parsing in `relay-server`)* | **CLOSED** | • **`ADR-0004:30,43,91,105,107,120` & `ADR-0005:29,39,56,74,76,85-86`:** Strictly removes all in-process PDF parsing from `services/relay-server` (`cargo-tree` CI gate asserts `0` direct/transitive `lopdf` dependency in `relay-server`); confines **BOTH `lopdf` inspection AND `qpdf` static rewrite** to Tier-1 jailed `--network=none` `services/pdf-sanitizer-worker` (`uid=65534`, `readOnlyRootFilesystem`, `cap_drop: ALL`, `seccomp-bpf`, `<= 200` pages, `FlateDecode` bomb guard, `256 MB` RAM cgroup, `30 s` kill, `1`-job BYOR semaphore).<br>• **`BOUNDED_CONTEXTS_AND_TIER_MAP.md:28,56-57,135,157,163,200,217` & `Ops Eval:32,204,208-215,343`:** Matched 1:1. |
| **`SEC-P3-04`**<br>*(Offline/hardware APK signing + `--network=none` build + APK v2/v3; Web SRI + WasmGC CSP)* | **CLOSED** | • **`ADR-0005:29,39,58,67,74,82` & `Ops Eval:31,124,131,134,281,341`:** Enforces hermetic `--network=none` dual-build bit-for-bit reproducible FOSS APKs, **`0` release signing keys in CI env vars/runners** (offline/hardware signing separation), and **APK v2+v3** + `SHA256SUMS.txt` + `.asc` + `.minisig` + Nostr release event (+ optional `Cosign`).<br>• **`ADR-0002:26,28,60,67,84,86,96`, `Ops Eval:127,280,341`, & `BOUNDED_CONTEXTS_AND_TIER_MAP.md:175,182,216`:** Locks Tier-1 `apps/client_flutter/web/**` + `infra/caddy/**` with **SRI (`integrity="sha384-..."`)** and strict WasmGC **CSP** (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`; **`0` `'unsafe-eval'`, `0` `'unsafe-inline'`**). |
| **`SEC-P3-05`**<br>*(Tier-1 glob hardening, drip-only relay clock, `breez-sdk-spark` CI feature-flag check, UX mirror)* | **CLOSED** | • **Tier-1 Globs & Default-Deny (`BOUNDED_CONTEXTS_AND_TIER_MAP.md:9,114-124,168-176,182-184,200,204`; `Ops Eval:274`; `ADR-0002:86`; `ADR-0005:76`):** Protects `**/Cargo.toml`, `Cargo.lock`, `deny.toml`, `**/pubspec.yaml`, `pubspec.lock`, `justfile`, `.agents/skills/**`, Desktop/Web security (`{linux,macos,windows}/**/security/**`, `macos/**/Security/**`, `web/**`), `infra/{caddy,pdf-sandbox,seccomp}/**`, `services/pdf-sanitizer-worker/**`, `crates/adapter-push-allowlist/**`, `crates/tools-sandbox/**`, `crates/app-runtime/src/lib.rs`, plus fail-closed **default-deny unmapped path -> Tier 1**.<br>• **Drip-Only Clock Isolation (`ADR-0003:17,68-69,93,102`; `BOUNDED_CONTEXTS_AND_TIER_MAP.md:29,127`):** `last_verified_relay_time_unix` strictly scoped to Classroom drip pacing; explicitly banned from overriding `ClockPort` on `NIP-42` `±300s`, `72h` merchant payout warning, `> 24h` stale-rate suppression, `SPEND_PIN_AUTOLOCK_SECONDS`, `NIP-40`, or duplicate-payment window (verified via adversarial `VirtualClock` test).<br>• **Bitcoin-Only CI Feature-Flag Assertion (`ADR-0003:56,86,93,105`; `BOUNDED_CONTEXTS_AND_TIER_MAP.md:122,130,217`):** `default-features = false` + mandatory CI `cargo metadata` / `cargo tree -e features` gate failing on any non-Bitcoin/stablecoin/EVM feature in `breez-sdk-spark`.<br>• **UX Mirror (`PHASE_1_UX_AND_FLOWS.md:683,780,787,794,847,851`):** Explicitly mirrors **`> 24h` stale-rate Sats-Only suppression** (Home `Bitcoin Price Widget`, Contacts Pay, Calculator, L1 fee display, §6.9 matrix) AND **4-character chunked full Bitcoin L1 address confirmation** (LTR monospace, zero truncation, network prefix check, `< 546` sub-dust block, `20%` dust-exit warning, fresh Spend PIN/Biometric). |

---

### (c) Decisions & ADR Links
- All four Phase 3 ADRs remain properly `Status: Proposed` (docs-only hygiene & tech-stack-open compliance preserved) and are **cleared from Security review** for Human Operator acceptance:
  - [`ADR-0002`](docs/adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](docs/adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](docs/adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](docs/adr/ADR-0005-supporting-services-push-scanning-and-cicd.md).
- Existing standing security gate remains active unchanged: any interim DPA-bound zero-retention CSAM API fallback prior to local NCMEC/IWF ESP vetting requires explicit `security-auditor` + Human Operator sign-off (`ADR-0005:56`, `Ops Eval:189`).

---

### (d) Open Risks / Non-Blocking Phase 4 Implementation Hygiene Notes (`Low` / Informational)
None of these block Phase 3 exit; track during Phase 4 Walking Skeleton implementation:
1. **Tighten Tier-2 `infra` Glob in Phase 4 `.agents/hooks.json`:** `BOUNDED_CONTEXTS_AND_TIER_MAP.md:201` lists Tier 2 `infra/**` with an explicit exclusion for Tier-1 `infra/{caddy,pdf-sandbox,seccomp}/**`. In Phase 4 `.agents/hooks.json`, encode Tier 2 narrowly as `infra/compose/**` (matching blueprint line 185) so any newly added `infra/<security-dir>/**` automatically falls into the Default-Deny -> Tier 1 catch-all.
2. **Client-Side Capability Token Generation & Zero Delete-Time Log Linkage (`ADR-0004:86` precedence over `Ops Eval:242`):** Follow authoritative `ADR-0004:86` so the client generates `random_256bit_token` via `EntropyPort` and transmits only `delete_token_hash` on upload, and ensure Blossom `DELETE /<sha256>` handlers never log `(caller_pubkey, sha256)` pairs.
3. **Phase 4 SSRF & Caddy CSP Edge Cases:** In `crates/adapter-push-allowlist`, ensure the dial-time IP validator also canonicalizes/blocks IPv4-mapped IPv6 (`::ffff:0:0/96`), unspecified (`0.0.0.0/8`, `::`), and multicast ranges; in `infra/caddy/**`, pair explicit non-wildcard `connect-src`/`img-src`/`worker-src` directives with the locked `'wasm-unsafe-eval'` CSP (keeping `'unsafe-eval'` and `'unsafe-inline'` strictly `0`).

---

### (e) Exit Status & Next Role
- **Phase 3 Exit Gate Security Verdict:** **`PASS`** (Security veto lifted; `SEC-P3-01`–`SEC-P3-05` closed).
- **Next Role:** `coordinator` (compile final Phase 3 multi-role gate sign-off packet for **Human Operator** ADR acceptance).