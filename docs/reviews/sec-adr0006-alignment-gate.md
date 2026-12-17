# Kijiji Alignment Package (`ADR-0006` + Pilot Roadmap) — Independent Security Gate Audit (`security-auditor`)

- **Verifier Role:** `security-auditor` (independent verifier `f1a2623b`; strictly read-only, `author != verifier`)
- **Date:** `2026-12-17`
- **Final Security Gate Verdict:** **`PASS`** (`0` Critical, `0` High, `0` Medium; Round 1 Security Veto **LIFTED**; `9/9` Round 1 findings **CLOSED**; `2` non-blocking Low implementation notes)
- **Audited Scope:** Baseline commit `04d4928` — [`docs/adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) (`Status: Proposed`, `382` lines) and [`docs/planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md`](../planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md) (`155` lines)

---

## 1. Round 1 -> Round 2 Finding Closure Ledger (`9/9 CLOSED`)

| Finding ID | Round 1 Severity | Round 2 Status | Direct Verified Closure Evidence (`file:line`) |
|---|---|---|---|
| **`SEC-ADR06-01`** | High | **CLOSED** | Pinned non-human relay-local `NIP-11` attestation via Tier-1 `ssrf.rs`, claimant-signed `kijiji:pop-claim:v1` bound to constant-time `Zeroize`'d preimage `R` OR pinned `kind:9735`, `300 s` bidirectional `ClockPort`, `POP_MIN_SETTLED_SATS`, atomic `merchant_pop_redemptions`, Mode B/C fallback to `90 s` physical QR (`ADR-0006:163-177,319,331,366`). |
| **`SEC-ADR06-02`** | High | **CLOSED** | `14 d` `WOT_NEWCOMER_COOLDOWN_DAYS` before issuing QRs or counting toward `NIP-58` badges, max `1` active unconsumed nonce/inviter, indexed rolling `86_400 s` / `30 * 86_400 s` issuance caps, canonical `#[serde(deny_unknown_fields)]` JSON framing (`pqr_<32hex>`), claimant-signed `NIP-43`, bidirectional clock check, constant-time `nonce_sha256`, `5 / 900 s` + IP claim throttle, cycle-proof CTE subtree revocation (`depth <= 16`, `nodes <= 500`, `Owner` immune, `Moderator` blocked from revoking Stewards), `30 d` accountability pause (`ADR-0006:143-162,318,330,365`; `Roadmap:78-79,126`). |
| **`SEC-ADR06-03`** | High | **CLOSED** | Fail-closed `CommunityRole::Tourist` positive allowlist denying `kind:13534`, `kind:30024`, Class B-1/B-2 Blossom, `PUT /api/v1/handles/*`, `PUT /blossom/upload`, `#general` default writes (`crates/core-protocol-engine/src/channel_acl.rs:213`), restricted cohorts/channels, unsolicited `kind:1059` DM spam, synchronous `live_revocation.rs` `CLOSED`; `origin_community_relay_url == target_community_relay_url` + active/dormant `known_private_relays` + partitioned SQLite/outbox + Choice 2 `RELAY_MEMBERSHIP_DORMANT` (`ADR-0006:137-142,177,179-186,319,364,366`). |
| **`SEC-ADR06-04`** | High | **CLOSED** | Same-origin `https://{$PCA_RELAY_HOST}/admin/` baked into `@sha256:` `pca-edge-caddy`, `/admin/*` `404` on `{$PCA_MEDIA_HOST}`, path-scoped `/admin/` CSP (`script-src 'self'`, `0` `'wasm-unsafe-eval'`, `0` bare `wss:`) + dual-profile SHA-384 SRI, ALL `apps/admin_web/**` Tier 1 + CI zero-`innerHTML`/`eval` lint + DOM-only Markdown previewer, Tier-1 `auth_nip98.rs`, SHA-256-hashed `adm_<32hex>` RAM sessions (`256` cap, `300 s` idle / `900 s` absolute TTL), zero query params on mutating routes, explicit per-module RBAC table, same-origin `POST /api/v1/admin/classroom/media`, pure-Rust `hyper`/`tokio` (`0` `reqwest`) read-only HTTP MCP (`0` `stdio`, `0` write tools), fail-closed `PCA_AI_ALLOWED_UPSTREAMS` blocking IPv4/IPv6 metadata, internal infra ports, non-LAN `http://`, redirects (`ADR-0006:191-232,320-321,348,367-372`). |
| **`SEC-ADR06-05`** | High | **CLOSED** | Zero shared community `nsec` / zero server key custody (`SEC-P2-001`) synced across both docs, local-Blossom Class A asset mirroring + jailed pure-Rust `lopdf` verify-only (`0` learner IP leakage to Origin Community X), bounded `classroom_import_provenance` `NIP-70` scope, local `NIP-43` `educator_pubkeys[]`, upgraded `reject_raw_html_or_script`, Class B-2 `uploader_pubkey: null` + `delete_token_hash` (`ADR-0006:240-250,322,373-375`; `Roadmap:104-110,127`). |
| **`SEC-ADR06-06`** | Medium | **CLOSED** | Same-origin `GET /api/v1/pos-display/sessions/{token}/branding/{avatar|cover}` keeping `/app/*` `img-src 'self' data:` unchanged + narrow `SEC-P4S1-07` Class A merchant raster amendment (`ADR-0006:256-264,322,377`). |
| **`SEC-ADR06-07`** | Medium | **CLOSED** | OS-paired Classic BT SPP/RFCOMM (`0` `BLUETOOTH_SCAN`, `0` location perms), Tier-1 pure ESC/POS stripping `0x1B`/`0x1D`, `ErrorCode::ReceiptPiiViolation` + dedicated receipt zero-PII validator permitting `public_merchant_qr_text` (`ADR-0006:265-272,322,361,378`; `Roadmap:67,126`). |
| **`SEC-ADR06-08`** | Medium | **CLOSED** | Two-stage Stage-1 `core-redaction` + Stage-2 `otel-collector.yaml` OTTL parity (`pqr_`/`pop_`/`adm_` + attribute keys), Owner client-side `kind:30078` Sovereign Export signing + transient table exclusion, explicit Tier-1 path list, fail-closed `PCA_ADMIN_EXTRA_ORIGINS`, zero-Docker-socket tmpfs Unix-socket PDF worker, hermetic AI-docs anti-poisoning lint (`ADR-0006:41,217,280-288,323,337-338,348,380-382`). |
| **`SEC-ADR06-09`** | Low | **CLOSED** | Explicit `*(existing)*` vs. `*(planned new)*` distinction in §6.3 (`ADR-0006:344-350`). |

---

## 2. Non-Blocking Low Implementation Notes (Milestones 1–3 Carry-Forward)

- **`SEC-ADR06-R2-NOTE-01`:** On the `kind:9735` zap-receipt PoP branch (`ADR-0006:169`), assert `inner_9734.pubkey == claimant_pubkey` AND `recipient_pubkey == active_verified_merchant_pubkey` in `NEG-20` to prevent third-party zap-receipt replay.
- **`SEC-ADR06-R2-NOTE-02`:** `crates/adapter-relay-policy/**`, `crates/adapter-ai-firewall/**`, `crates/adapter-classroom-sync/**`, and `crates/adapter-ai-assistant/**` (`ADR-0006:348-349`) are existing reserved globs in `BOUNDED_CONTEXTS_AND_TIER_MAP.md` & `.agents/hooks/guard.mjs` rather than scaffolded workspace members in `Cargo.toml:6-23`.

- **Final Verdict:** **`PASS`** (`0` Critical, `0` High, `0` Medium; Round 1 Security Veto **LIFTED**).
