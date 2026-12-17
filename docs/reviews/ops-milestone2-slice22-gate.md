---
role: deploy-ops
slice: Milestone 2 Slice M2.2
contract: ARCH-M2S2-001
baseline: 133c0c3
date: 2026-12-17
verdict: PASS
author_not_verifier: true
read_only_audit: true
---
# Milestone 2 Slice M2.2 (Live `wss://` Community & International Relay Sync, Blossom Media & Worker Isolate FFI) — Independent Deploy-Ops Readiness Gate (`deploy-ops`)

- **Verifier Role:** `deploy-ops` (strictly read-only independent audit; `author != verifier`)
- **Date:** `2026-12-17`
- **Final Deploy-Ops Gate Verdict:** **`PASS`** (`0` Critical, `0` High, `0` Medium; `1` operational Stage-6 reminder)
- **Audited Scope:** Slice M2.2 dependency/feature graph, CI & APK packaging, Stage-2 OTel redaction, and live staging relay wire parity on baseline commit `133c0c3` against [`ARCH-M2S2-001`](../architecture/MILESTONE_2_SLICE_M22_LIVE_RELAY_CONTRACT.md)

---

## 1. Operational, Supply-Chain, Packaging & Wire Parity Ledger

| Operational Domain / Control | Outcome | Direct Verified Evidence |
|---|---|---|
| **Lockfile & Workspace Graph Isolation (`OPS-M22-01`)** | **PASS** | Verified **`0` new external crates/versions** in `Cargo.lock`, **`0` `pubspec.yaml` changes**, acyclic workspace dependency graph, and default zero-TLS isolation preserved. |
| **CI & `justfile` Offline TLS + Dual FFI Export Parity (`OPS-M22-02`)** | **PASS** | Verified `justfile` `check-live-tls-offline` + dual **`17` prod / `0` test** `check-prod-ffi-exports` (default & `--features live-network`) aligned with `.github/workflows/ci.yml:128-138`. |
| **Reproducible FOSS APK Script & Static Audit (`GC5-09`)** | **PASS** | Verified `.ci/reproducible-apk/build_reproducible_apk.sh:82-104` builds `--features live-network` with `ZERO_AR_DATE=1` & deterministic `CFLAGS_*`; `node scripts/verify_reproducible_apk.mjs --audit-static-only` **`PASS`** (`28` files). |
| **Stage-2 OTel Collector R3.3 Redaction Pipeline** | **PASS** | Verified `infra/compose/otel-collector.yaml` (`139` OTTL statements, linear Go RE2, **`7/7` decoy payloads scrubbed**). |
| **Live `bb-kimbo-relay-01` (`c953f88`) Wire Parity** | **PASS** | Verified exact wire parity with live `bb-kimbo-relay-01` (`c953f88`): `GET /`, `PUT /blossom/upload`, `GET /blossom/{sha256}`, `X-Nostr-Auth` `kind:27235` `±60 s`, and `X-Blossom-Class: B-1`. |

---

## 2. Operational Reminder (Stage-6 `GC5-09`)

- **Builder Image Rebuild & Split-ABI Size Record:** Rebuild `.ci/reproducible-apk/Dockerfile` before Stage-6 `just verify-reproducible-apk` and record post-M2.2 split-ABI APK sizes (`<= 35 MiB`/ABI).

- **Final Verdict:** **`PASS`** (`0` Critical, `0` High, `0` Medium).
