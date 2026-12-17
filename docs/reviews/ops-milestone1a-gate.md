# Milestone 1A (`ADR-0006` Acceptance, Tier-1 Guard Sync, Neutral Kijiji Rebrand & `NEG-19` Gate) — Independent Deploy-Ops Readiness Gate (`deploy-ops`)

- **Verifier Role:** `deploy-ops` (independent verifier `8c9387ef`; strictly read-only, `author != verifier`)
- **Date:** `2026-12-17`
- **Final Deploy-Ops Gate Verdict:** **`PASS`** (`0` blockers; Phase 5 `GC5-10` honestly **`HOLD`**; `1` non-blocking post-M1A digest-refresh carry-forward note)
- **Audited Scope:** Milestone 1A working tree on commit `4fc516e` — `infra/compose/.env.{byor,managed}.example`, `scripts/verify_reproducible_apk.mjs`, `scripts/verify_web_sri_and_csp.test.mjs`, `.github/workflows/ci.yml:43-73`, `justfile:48-60`, and [`docs/planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md`](../planning/KIJIJI_PILOT_ROADMAP_AND_ALIGNMENT.md)

---

## 1. Operational, Packaging & CI Parity Verification Ledger

| Operational Domain / Gate | Outcome | Direct Verified Evidence |
|---|---|---|
| **Neutral Compose Environment Templates** | **PASS** | Verified `infra/compose/.env.byor.example:8-9` and `infra/compose/.env.managed.example:8-9` migrated cleanly to neutral Kijiji defaults (`kijiji-community` / `"Kijiji Community"`) preserving 7-point fail-closed boot and **`0` real secrets**. |
| **`GC5-09` Reproducible APK Static Audit & Self-Tests** | **PASS** | Verified `node scripts/verify_reproducible_apk.mjs --audit-static-only` **`PASS`** and `verify_reproducible_apk.test.mjs` **`5/5 PASS`**. |
| **Web CSP & Edge Security Verifier Self-Tests** | **PASS** | Verified `verify_web_sri_and_csp.test.mjs` **`9/9 PASS`**. |
| **CI Workflow & `justfile` 1:1 Parity** | **PASS** | Verified exact 1:1 command parity across `.github/workflows/ci.yml:43-73` and `justfile:48-60` (hook tests, FFI export-table, CSP/Caddy, storage-parity, Spark Bitcoin-only, reproducible APK tests + static audit, `NEG-19` tests + governance check). |
| **Release-Gate & Milestone Boundary Discipline** | **PASS** | Verified Phase 5 Production Go-Live (`GC5-10`) remains honestly **`HOLD`** with clean separation between Milestone 1A (governance/rebrand/`NEG-19`) and Milestone 1B (live Staging BYOR VPS provisioning & soak). |

---

## 2. Non-Blocking Post-Milestone-1A Carry-Forward Note

- **Post-M1A Reproducible APK Digest Refresh (Milestone 1B / RC):** Re-run `just verify-reproducible-apk` during Milestone 1B / RC packaging to refresh recorded reproducible APK SHA-256 digests reflecting the neutral `org.kijiji.community` / `"Kijiji"` manifest rebrand.

- **Final Verdict:** **`PASS`** (`0` blockers; `GC5-10` remains **`HOLD`**).
