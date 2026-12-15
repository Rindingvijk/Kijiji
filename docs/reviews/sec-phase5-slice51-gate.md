# Phase 5 Slice 5.1 — Independent Security Gate Audit (`security-auditor`)

- **Verifier Role:** `security-auditor` (strictly read-only independent audit; `author != verifier`)
- **Date:** `2026-12-15`
- **Round 1 Verdict:** `BLOCKED` (`SEC-P5S1-01` [High], `SEC-P5S1-02` [High], `SEC-P5S1-03` [Medium], `SEC-P5S1-04` [Medium], `SEC-P5S1-05`..`07` [Low])
- **Round 2 Final Security Gate Verdict:** **`PASS`** (`0 Critical`, `0 High`, `0 Medium`, `0 Low` open; all 7 `SEC-P5S1-01`..`07` and prior carry-forwards `SEC-P4S6-CODE-04` & `CR-P4S6-06` verified closed)

---

## 1. Round 1 -> Round 2 Security Finding Closure Ledger

| Finding | Severity | Round 1 Defect | Round 2 Outcome & Verified Evidence |
|---|---|---|---|
| **`SEC-P5S1-01`** | High | OTel Stage-2 BOLT11 / `Authorization` / 16-class R3.3 redaction gaps | **CLOSED** — `infra/compose/otel-collector.yaml` enforces 135 OTTL statements covering all 16 R3.3 sensitive classes across `attributes`, `resource.attributes`, and `body`. |
| **`SEC-P5S1-02`** | High | Docker bridge Caddy IP rate-limit collapse | **CLOSED** — Fail-closed `PCA_TRUSTED_PROXY_IP` validation restricted to a single loopback/RFC1918/ULA address (`services/relay-server/src/startup_preflight.rs`), static Caddy bridge IPs `172.29.0.2` / `172.30.0.2` (`infra/compose/docker-compose.{byor,managed}.yml`), and `SEC-P4S5-CODE-01` `X-Forwarded-For` spoofing regression test (`services/relay-server/tests/relay_integration_tests.rs`). |
| **`SEC-P5S1-03`** | Medium | POSIX `. .env` sourcing in rollback procedure | **CLOSED** — Replaced with Docker Compose v2 `--env-file` rollback invocation in `docs/ops/CANARY_SLO_AND_ROLLBACK_RUNBOOK.md`. |
| **`SEC-P5S1-04`** | Medium | `ntfy` web UI and client IP logging exposure | **CLOSED** — Hardened `ntfy:2586` configuration paired with Caddy CSP headers (`infra/caddy/Caddyfile`, `infra/compose/`). |
| **`SEC-P5S1-05`..`07`** | Low | Local bindings, `NEG-02` probe alignment, CSP/SRI parser edge cases & Docker build context hygiene | **CLOSED** — `127.0.0.1:8080/8081` local bindings enforced; `NEG-02` `auth-required:` and Blossom `401` JSON probes aligned; `scripts/verify_web_sri_and_csp.mjs` hardened with comma, directive, brace-depth, scoped-header, and `handle_path` guards; default-deny `.dockerignore` added. |

---

## 2. CI Supply Chain & Carry-Forward Security Closures

- **CI Workflow Hardening (`.github/workflows/ci.yml`):** Verified top-level `permissions: contents: read` and `14/14` `uses:` references pinned to 40-character commit SHAs.
- **`CR-P4S6-06` (`crates/core-protocol-engine/src/ssrf.rs`):** `MAX_LNURL_URL_LEN=4096` cap verified **CLOSED**.
- **`SEC-P4S6-CODE-04` (`scripts/verify_web_sri_and_csp.mjs`):** Optional Phase 5 CSP hardening verified **CLOSED**.
- **Final Verdict:** **`PASS`** (`0` open findings).
