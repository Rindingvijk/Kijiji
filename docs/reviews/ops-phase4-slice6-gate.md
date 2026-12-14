# Phase 4 Slice 6 — Independent Deploy-Ops & CI Readiness Gate (`deploy-ops`)

- **Verifier Role:** `deploy-ops` (strictly read-only independent audit; `author != verifier`)
- **Date:** `2026-12-14`
- **Round 1 Verdict:** `BLOCKED` (`OPS-P4S6-01` [High]: stale `subosito/flutter-action@v2.9.1` calling retired `actions/cache@v3`; `OPS-P4S6-03` [Low]: `mode=memory` SQLite URI)
- **Final Post-Remediation Verdict:** **`PASS`** (both `OPS-P4S6-01` and `OPS-P4S6-03` verified closed with live binary/upstream checks)

---

## 1. Verified Operational Pillars

| Pillar | Outcome | Direct Evidence |
|---|---|---|
| **1. `.github/workflows/ci.yml`** | **PASS** | 3-job fail-fast DAG (`governance-and-hooks` -> parallel Rust & Flutter), `permissions: contents: read`, `persist-credentials: false`, `SQLX_OFFLINE: "true"`, `0` secrets, `0` untrusted expressions in `run:`, **13/13 `uses:` pinned to live-verified 40-char commit SHAs** (`subosito/flutter-action@65e5822761c45b7f5db6a348c78e39e77e3ff2dc # v2.24.0` using `actions/cache@v5`), all toolchains (`rustc 1.100.1`, `Flutter 3.50.2`, `just 1.59.0`, `Node 22.13.1`) verified on upstream mirrors. |
| **2. `justfile` & `scripts/*.mjs`** | **PASS** | Dual-shell (`sh -cu` & PowerShell 5.1) portability verified; `just check-governance` (`Exit 0`), `just check-zero-lopdf` (`Exit 0`), `just check-prod-ffi-exports` (`Exit 0`, live PE32+ `17 prod / 0 test / 0 undeclared`); quoted YAML & `secrets[` checks verified in `scripts/check_governance_ci.mjs`. |
| **3. Relay Boot Config, PostgreSQL `0001`+`0002` & Opt-In Live Features** | **PASS** | Live `relay-server.exe` binary tested across 5 misconfigured boot probes (`PCA_BIND_ADDR`, unset `PCA_DATABASE_URL`, `:memory:`, case-variant `MoDe=MeMoRy`, malformed `PCA_LNURL_MODE` with secret canary): all 5 exited `1` pre-DB/pre-bind with `echo_canary=False`. `migrations/relay_postgres/{0001,0002}.sql` verified 9-table/9-index parity & `0` SQLite-isms. Opt-in `live-tls`, `live-spark-sdk`, `live-relay-tls` pass offline `cargo check`/`clippy` with `0` new external crates in `Cargo.lock`. |
| **4. Web Offline Sovereignty (`scripts/verify_web_sri_and_csp.mjs`)** | **PASS** | Byte-for-byte SHA-384 SRI verified, `0` inline scripts, strict CSP + `no-referrer`, `"useLocalCanvasKit":true` + local `canvaskit.wasm`, bounded Flutter 3.50.2 SDK dead-branch fallback allowlist verified safe across all `11` bundle files. |

---

## 2. Phase 5 Operational Carry-Forwards (`OPS-P4S6-04` — Scoped to Phase 5)
1. Emit HTTP `Content-Security-Policy` (enforcing `frame-ancestors 'none'`) & `Referrer-Policy: no-referrer` headers on Phase 5 BYOR Caddy reverse proxy.
2. Keep `EmbarkStudios/cargo-deny-action` Linux-only (`ubuntu-latest`) if a cross-OS matrix is added in Phase 5; first live GitHub Actions run audits transitive `Cargo.lock` licenses against `deny.toml`.
3. Wire live `sqlx::PgPool` runtime & containerized PostgreSQL `0001`+`0002` apply/rollback drill during Phase 5 Staging Bring-Up.
4. Run `just verify-web-build-sri` alongside `just verify-r3-gate` during local release checks (already automated in CI Job 3).
- **Final Verdict:** **`PASS`**.
