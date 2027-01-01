# Staging, BYOR Sovereign Deployment, Backup & Release Pre-Flight Runbook (`Project_Communty_App`)

- **Document Status:** `Phase 5 Slices 5.1–5.3 Operational Runbook — Ready for Independent Verification (code-reviewer, security-auditor)`
- **Owner Role:** `deploy-ops` *(Exclusive Write Path: `docs/ops/**`; independent review required per `author != verifier`)*
- **Date (UTC):** `2026-12-15`
- **Signed-Off Baselines:** Phase 4 `08f84a6` | Slice 5.1 `2560bca` | Slice 5.2 & PR 5.3a–5.3b Tier-1 HITL Approved (`2026-12-15`, Ramon Korpel)
- **Accepted ADRs Honored (`0` deviations):** `ADR-0001`, [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md), `ADR-0006`–`ADR-0008`
- **Human Operator Approved Phase 5 Staging Strategy (`2026-12-15` / `ADR-0008` `2027-01-01`, Ramon Korpel):**
  - **A1:** Start staging locally via **Docker Desktop (BYOR + Self-Hosted PostgreSQL + Observability profiles)** first, then move to a sovereign **BYOR Linux VPS (e.g., Hetzner `CAX11`/`CX22` €4–5/mo)** for Pilot #1.
  - **A2:** Stay local for Slices 5.1–5.3; connect remote Git/CI in **Slice 5.4**.
  - **A3:** Execute Slices strictly in order: **`5.1` (Packaging, Edge, Probes/Metrics, `FF_*`, Runbooks) -> `5.2` (Live PostgreSQL `PgPool` & Stage 6 Parity) -> `5.3` (Opt-in Live TLS + Bitcoin-only Spark on Signet/Testnet — locked to `Network::Regtest` in PR 5.3b per `ARCH-P5S3-001` §6) -> `5.4` (Live CI, Soak, `< 60 s` Rollback, Reproducible APK & Go-Live)**.
- **Companion & Governing References:**
  - [`docs/ops/CANARY_SLO_AND_ROLLBACK_RUNBOOK.md`](CANARY_SLO_AND_ROLLBACK_RUNBOOK.md) *(Canary Rings 0–2, 7 Synthetic Probes, Alertmanager `P0`/`P1`/`P2` Playbooks, 8 Core `FF_*` Kill Switches & Timed `< 60 s` Rollback Drill)*
  - [`docs/ops/PHASE_5_EXECUTION_PLAN.md`](PHASE_5_EXECUTION_PLAN.md) *(§2.1–§2.4 Slice 5.1 Scope, §3 Slice 5.2 Dual-Storage Parity, §5.4 Go-Live Gates `GC5-01`–`GC5-10`)*
  - [`docs/architecture/PHASE_5_SLICE_52_DUAL_STORAGE_CONTRACT.md`](../architecture/PHASE_5_SLICE_52_DUAL_STORAGE_CONTRACT.md) *(Slice 5.2 Dual `RelayDbPool` Contract, `validate_database_url_policy`, `.down.sql` Drills, `just test-storage-parity` & Self-Hosted PostgreSQL TLS)*
  - [`docs/architecture/PHASE_5_SLICE_53_LIVE_TLS_AND_SPARK_CONTRACT.md`](../architecture/PHASE_5_SLICE_53_LIVE_TLS_AND_SPARK_CONTRACT.md) *(Slice 5.3 Opt-In Pure-Rust Live TLS PR 5.3a & Bitcoin-Only `breez-sdk-spark` `0.29.0` Regtest PR 5.3b)*
  - [`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](DEPLOYMENT_AND_ROLLBACK_BASELINE.md) *(Environment Promotion, R3.5, R3.6 & Release Gate)*
  - [`docs/ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](PHASE_2_INTEGRATION_OPS_AND_SLAS.md) *(SLAs `INT-01`–`INT-09`, Fail-Closed Preflight §2.2, Backups §2.4, Sovereign Exit §2.5, Probes §5.1–§5.2)*
  - [`docs/ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md`](PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md) *(BYOR `$5–$10/mo` Envelope, PDF Sandbox, Observability)*
  - [`docs/reviews/ops-phase4-slice6-gate.md`](../reviews/ops-phase4-slice6-gate.md) *(`OPS-P4S6-04` #1–#4 Closure)*
  - Infra & Code Baselines: [`justfile`](../../justfile), [`infra/relay/Dockerfile`](../../infra/relay/Dockerfile), [`infra/pdf-sandbox/Dockerfile`](../../infra/pdf-sandbox/Dockerfile), [`infra/seccomp/pdf-worker.json`](../../infra/seccomp/pdf-worker.json), [`infra/caddy/Caddyfile`](../../infra/caddy/Caddyfile), [`infra/caddy/Caddyfile.local`](../../infra/caddy/Caddyfile.local), [`infra/compose/docker-compose.byor.yml`](../../infra/compose/docker-compose.byor.yml), [`infra/compose/docker-compose.postgres-observability.yml`](../../infra/compose/docker-compose.postgres-observability.yml), [`infra/compose/docker-compose.lnurl.override.yml`](../../infra/compose/docker-compose.lnurl.override.yml), [`infra/compose/.env.byor.example`](../../infra/compose/.env.byor.example), [`infra/compose/.env.postgres-observability.example`](../../infra/compose/.env.postgres-observability.example), [`infra/compose/alerts/slo_rules.yml`](../../infra/compose/alerts/slo_rules.yml), [`infra/compose/prometheus.yml`](../../infra/compose/prometheus.yml), [`infra/compose/otel-collector.yaml`](../../infra/compose/otel-collector.yaml), [`crates/adapter-wallet-spark/src/live_spark.rs`](../../crates/adapter-wallet-spark/src/live_spark.rs), [`services/relay-server/src/db.rs`](../../services/relay-server/src/db.rs), [`services/relay-server/src/main.rs`](../../services/relay-server/src/main.rs), [`services/relay-server/src/startup_preflight.rs`](../../services/relay-server/src/startup_preflight.rs), [`services/relay-server/src/tombstone_ledger.rs`](../../services/relay-server/src/tombstone_ledger.rs), [`services/relay-server/src/sovereign_export.rs`](../../services/relay-server/src/sovereign_export.rs), [`scripts/check_spark_bitcoin_only.mjs`](../../scripts/check_spark_bitcoin_only.mjs), [`scripts/test_storage_parity.mjs`](../../scripts/test_storage_parity.mjs), [`scripts/verify_web_sri_and_csp.mjs`](../../scripts/verify_web_sri_and_csp.mjs).

---

## 0. Canonical Environment Variable & Fail-Closed Preflight Contract

`services/relay-server` enforces a **7-point fail-closed boot gate** ([`startup_preflight.rs`](../../services/relay-server/src/startup_preflight.rs), [`main.rs`](../../services/relay-server/src/main.rs)) before opening any database pool or binding a TCP listener. If any mandatory invariant is unset, malformed, or weakened, the process emits a strictly redacted JSON `RELAY_FAIL_CLOSED_MISCONFIGURED` stderr record (**zero raw environment values echoed**) and exits non-zero.

> [!CAUTION]
> **Zero Real Secrets in Git or Docs (`10-security-invariants.md` #1):** Never commit real passwords, TLS keys, backup KEKs, `PCA_BREEZ_API_KEY`, or production `.env` files into Git. All templates use `<REDACTED_SECRET>` or synthetic placeholders only; live operator `.env` files MUST remain outside version control with `chmod 600`.

### 0.1 Complete Runtime Environment Matrix (1:1 with `relay-server` & Slice 5.1/5.2 Compose Bundles)

| Variable | Required? | Verified Contract / Safe Value | Notes & Fail-Closed Guard |
|---|---|---|---|
| `PCA_BIND_ADDR` | Optional (default `127.0.0.1:8080`) | `0.0.0.0:8080` inside isolated Compose bridge (never published to host public interface; loopback `127.0.0.1:8080` on bare-metal) | Invalid `SocketAddr` fails closed pre-bind (`main.rs`). |
| `PCA_DATABASE_URL` | **Mandatory** | **BYOR (Slice 5.1+):** `sqlite:///var/lib/pca/relay.db`<br>**Self-Hosted PostgreSQL + Observability (`ADR-0008`):** `postgres://pca_relay:<REDACTED_SECRET>@postgres:5432/pca_relay?sslmode=verify-full&sslrootcert=/etc/pca/certs/pg-ca.crt` *(minimum non-loopback floor `sslmode=require`; `verify-full` recommended)* | Enforced pre-bind by `validate_database_url_policy` (`SEC-P5S2-SPEC-01`): rejects unset/empty/whitespace/control chars, raw or percent-decoded `:memory:`/`mode=memory`, Unix-socket/multi-host/query-`host`/`hostaddr`/duplicate-`sslmode` smuggling, and any non-loopback PostgreSQL DSN lacking explicit URI `sslmode=require\|verify-ca\|verify-full` (exact `127.0.0.1`/`::1`/`localhost` permits `sslmode=disable` strictly for local parity drills). Statement logging is hard-disabled; **zero** raw DSN/credentials/`sqlx::Error` echo to stderr, logs, `/readyz`, or `/metrics`. |
| `REQUIRE_RELAY_MEMBERSHIP` | **Mandatory** | `true` | Boot invariant #1 (`NEG-02`); anything other than `"true"` aborts boot. |
| `NIP42_ENFORCE_READ` | **Mandatory** | `true` | Boot invariant #2 (`REQ` auth required). |
| `NIP42_ENFORCE_WRITE` | **Mandatory** | `true` | Boot invariant #3 (`EVENT` auth required). |
| `REJECT_LEGACY_NIP04` | **Mandatory** | `true` | Boot invariant #4 (unconditional `kind:4` ban). |
| `PCA_RATE_LIMITER_ENABLED` | **Mandatory** | `true` | Boot invariant #5 (CGNAT-safe per-IP `100` WS / per-pubkey `5` WS / `60` events/min). |
| `PCA_CANONICAL_WSS_URL` | **Mandatory** | `wss://relay.<domain>` *(enforces Phase 2 `RELAY_CANONICAL_WSS_URL` invariant)* | Boot invariant #6 (`main.rs`): exact lowercase `wss://` FQDN bound to `NIP-42` `kind:22242` `relay` tag. |
| `OWNER_PUBKEY` | **Mandatory** | `<OWNER_PUBKEY_64_HEX_LOWERCASE>` | Boot invariant #7 (`main.rs`): canonical 64-char lowercase hex public key (**never `nsec`!**). |
| `PCA_COMMUNITY_SLUG` | **Mandatory** | `3..=48` lowercase `[a-z0-9-]` (e.g. `kijiji-local-pilot`) | No leading/trailing `-` (`run_startup_preflight` in `startup_preflight.rs`). |
| `PCA_BLOSSOM_URL` | **Mandatory** | `https://media.<domain>` | **Distinct isolated media origin mandatory:** fails closed if `blossom_host == wss_host` (`run_startup_preflight` in `startup_preflight.rs`). |
| `PCA_COMMUNITY_NAME` / `PCA_WELCOME_SUMMARY` / `PCA_LOCAL_CURRENCY` | Recommended | Non-PII 7-field Directory Card strings; currency `KES` / `BIF` / `PKR` / `USD` / `EUR` / `ZAR` | Validated by Zero-GPS 7-field Directory Card & `NIP-11` self-check (`validate_directory_card` in `startup_preflight.rs`). |
| `PCA_RELAY_HOST` / `PCA_MEDIA_HOST` | **Mandatory (Caddy)** | `relay.<domain>` and `media.<domain>` (local: `relay.localhost` / `media.localhost`) | Enforces strict origin separation in [`infra/caddy/Caddyfile`](../../infra/caddy/Caddyfile) & [`infra/caddy/Caddyfile.local`](../../infra/caddy/Caddyfile.local). |
| `PCA_NTFY_HOST` | Optional (`--profile push`) | `push.<domain>` | Used only when `--profile push` is active (`binwiederhier/ntfy:v2.11.0`, non-root on unprivileged port **`2586`** with `NTFY_WEB_ROOT=disable`, `NTFY_LOG_LEVEL=fatal`, `NTFY_ENABLE_SIGNUP=false`, `NTFY_ATTACHMENT_TOTAL_SIZE_LIMIT=0`, proxied via Caddy `reverse_proxy ntfy:2586`). |
| `PCA_TRUSTED_PROXY_IP` | Optional *(pinned in Compose)* | Pinned static RFC1918 IP of `caddy` on private `edge_net` (`172.29.0.2` in BYOR, `172.30.0.2` in PostgreSQL + Observability; never public IP or wildcard) | Strictly reads the **rightmost `X-Forwarded-For` hop** appended by Caddy and **ignores `X-Real-IP`** when the peer IP matches `PCA_TRUSTED_PROXY_IP`, preventing client header-spoofing bypasses on volatile rate limiters. Invalid IP fails closed pre-bind. |
| `PCA_METRICS_BIND_ADDR` | Optional (default **unset**) | **BYOR Zero-Tax:** unset/disabled (`0 MB` extra ops RAM).<br>**Self-Hosted PostgreSQL + Observability (`docker-compose.postgres-observability.yml`):** `172.28.0.10:9090` (internal `ops_net` `172.28.0.0/24`) or loopback `127.0.0.1:9090` | Fail-closed bind guard refuses non-loopback unless `PCA_METRICS_ALLOW_PRIVATE_BIND=true` AND address is RFC1918/ULA private-only (public IPs always rejected). |
| `PCA_METRICS_ALLOW_PRIVATE_BIND` | Optional (default `false`) | `false` (BYOR) / `true` (PostgreSQL + Observability private Docker ops network only) | Strictly `"true"` or `"false"`. Never expose metrics via Caddy or host public ports. |
| `PCA_LNURL_*` *(9 variables)* | Optional *(all-unset OR strict via override)* | `PCA_LNURL_MODE` (`mode_a\|mode_b\|mode_c`), `PCA_LNURL_DOMAIN`, `PCA_LNURL_NIP05_DOMAIN`, `PCA_LNURL_NOSTR_PUBKEY`, `PCA_LNURL_ZAP_PUBLISHER_PUBKEY` *(Mode A required; Mode B/C forbidden)*, `PCA_LNURL_EXPOSE_PUBLIC_NIP05`, `PCA_LNURL_ALLOW_CUSTOM_BYO`, `PCA_LNURL_MIN_SENDABLE_MSATS` (`1000`), `PCA_LNURL_MAX_SENDABLE_MSATS` (`10000000000`) | If **any single** `PCA_LNURL_*` variable is set (even `""`), strict mode activates and fails closed on any partial/invalid field (`parse_lnurl_env_config` in `startup_preflight.rs`). Base Compose files intentionally omit `PCA_LNURL_*`; enable Mode A/B/C by layering `-f infra/compose/docker-compose.lnurl.override.yml` (§2.6). |
| `FF_*` *(8 core runtime kill switches)* | Optional *(strict bool defaults)* | `FF_BLOSSOM_UPLOADS_ENABLED=true`, `FF_INT06_STRICT_QUARANTINE=false`, `FF_POS_DISPLAY_ENABLED=true`, `FF_MERCHANT_DISCOUNT_PUBLISH=true`, `FF_PUSH_BRIDGE_ENABLED=true`, `FF_CLASSROOM_FEDERATED_SYNC=true`, `FF_PUBLIC_NOSTR_SCOPE_ENABLED=true`, `FF_FIAT_RATE_SECONDARY_ONLY=false` *(per `ADR-0008`, `FF_MANAGED_TENANT_PROVISIONING` was permanently removed)* | Strictly `"true"` or `"false"` (`parse_feature_flags_env_config` in `startup_preflight.rs`); invalid value aborts boot fail-closed. Full matrix & incident playbooks in [`CANARY_SLO_AND_ROLLBACK_RUNBOOK.md`](CANARY_SLO_AND_ROLLBACK_RUNBOOK.md) §4. |
| `PCA_BREEZ_API_KEY` *(Slice 5.3b Opt-In)* | Optional *(Regtest)* / Required *(Mainnet)* | `<REDACTED_SECRET>` *(injected strictly via runtime host/client env, `0` commits)* | Runtime-only Spark SDK key (`CR-P3-07`, `Zeroizing<String>`, redacted `Debug`). Staging `Network::Regtest` operates with or without a key; `Network::Mainnet` (`live-spark-mainnet`, OFF until Slice 5.4 Go-Live) fails closed without a runtime key while keeping `NIP-47` NWC parity. |

---

## Track 1 — Local Docker Desktop Staging (Windows PowerShell / macOS / Linux)

Per Human Operator Decision **A1**, all Slice 5.1–5.2 operational validation starts on **local Docker Desktop** using synthetic data only (**zero real member PII, zero real keys, zero Mainnet sats**).

### 1.1 Local Prerequisites
1. **Docker Desktop** (with Compose v2: `docker compose version`), **Node.js `>= 20`** (tested `22.13.1`), **`just`**, **`curl`**, and the Rust + Flutter toolchains for Web Companion pre-build.
2. Build and SRI-stamp the static offline Web Companion bundle so Caddy serves verified static assets (never mutates tracked `apps/client_flutter/web/index.html`):
   ```powershell
   # Run from repository root (Windows PowerShell 5.1 or macOS/Linux sh)
   just verify-web-build-sri
   ```
3. Verify zero syntax errors in both [`infra/caddy/Caddyfile.local`](../../infra/caddy/Caddyfile.local) and [`infra/caddy/Caddyfile`](../../infra/caddy/Caddyfile) before starting containers:
   ```bash
   # Linux / macOS
   docker run --rm -v "$(pwd)/infra/caddy:/etc/caddy:ro" caddy:2.9.1-alpine caddy validate --config /etc/caddy/Caddyfile.local --adapter caddyfile
   docker run --rm -v "$(pwd)/infra/caddy:/etc/caddy:ro" caddy:2.9.1-alpine caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
   ```
   ```powershell
   # Windows PowerShell 5.1
   docker run --rm -v "${PWD}\infra\caddy:/etc/caddy:ro" caddy:2.9.1-alpine caddy validate --config /etc/caddy/Caddyfile.local --adapter caddyfile
   docker run --rm -v "${PWD}\infra\caddy:/etc/caddy:ro" caddy:2.9.1-alpine caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
   ```

### 1.2 Prepare Local Zero-Secret Environment Files
Copy [`infra/compose/.env.byor.example`](../../infra/compose/.env.byor.example) and [`infra/compose/.env.postgres-observability.example`](../../infra/compose/.env.postgres-observability.example) to untracked local staging files (verify `.env*.local` is never staged with `git status`):

```bash
# Linux / macOS
cp infra/compose/.env.byor.example infra/compose/.env.byor.local
cp infra/compose/.env.postgres-observability.example infra/compose/.env.postgres-observability.local
chmod 600 infra/compose/.env.byor.local infra/compose/.env.postgres-observability.local
```
```powershell
# Windows PowerShell 5.1
Copy-Item infra\compose\.env.byor.example infra\compose\.env.byor.local
Copy-Item infra\compose\.env.postgres-observability.example infra\compose\.env.postgres-observability.local
```

In `infra/compose/.env.byor.local` (and `.env.postgres-observability.local`), uncomment the **Local Docker Desktop Testing Overrides** block (`auto_https off`, zero public DNS, routing Primary Relay + Web Companion to loopback **`http://127.0.0.1:8080`** and Isolated Blossom Media to loopback **`http://127.0.0.1:8081`** so plaintext staging ports are never exposed to LAN `0.0.0.0`):
- `PCA_CADDYFILE=../caddy/Caddyfile.local`
- `PCA_HTTP_PORT=127.0.0.1:8080` and `PCA_CADDY_HTTP_TARGET=8080`
- `PCA_HTTPS_PORT=127.0.0.1:8081` and `PCA_CADDY_HTTPS_TARGET=8081`
- `PCA_RELAY_HOST=relay.localhost` and `PCA_MEDIA_HOST=media.localhost`
- `PCA_CANONICAL_WSS_URL=wss://relay.localhost` and `PCA_BLOSSOM_URL=https://media.localhost`
- `PCA_WEB_BUNDLE_DIR=../../apps/client_flutter/build/web`
- `PCA_COMMUNITY_SLUG=kijiji-local-pilot` (or `local-staging`)
- `PCA_COMMUNITY_NAME="Kijiji Community"` and `PCA_WELCOME_SUMMARY="Closed Bitcoin circular economy community."` *(always double-quote space-containing values)*
- `OWNER_PUBKEY=<SYNTHETIC_64_HEX_TEST_PUBKEY>` *(synthetic test key only — zero real secrets!)*
- `PCA_DATABASE_URL`:
  - **BYOR (`.env.byor.local`):** `sqlite:///var/lib/pca/relay.db`
  - **Self-Hosted PostgreSQL + Observability (`.env.postgres-observability.local`, `ADR-0008`):** `postgres://pca_relay:<REDACTED_SECRET>@postgres:5432/pca_relay?sslmode=verify-full&sslrootcert=/etc/pca/certs/pg-ca.crt` *(replace `<REDACTED_SECRET>` strictly on the untracked local `.env.postgres-observability.local` matching `POSTGRES_PASSWORD`; zero real credentials committed to Git!)*
- All 5 mandatory boolean boot flags (`REQUIRE_RELAY_MEMBERSHIP`, `NIP42_ENFORCE_READ`, `NIP42_ENFORCE_WRITE`, `REJECT_LEGACY_NIP04`, `PCA_RATE_LIMITER_ENABLED`) set to `true`.
- On `.env.postgres-observability.local`, also set a local non-production `POSTGRES_PASSWORD=<REDACTED_SECRET>` placeholder replacement (never commit!), set `PCA_PG_TLS_DIR=./certs/postgres` + `PCA_PG_CA_DIR=./certs/postgres-ca` (§1.4.1), and retain `PCA_METRICS_BIND_ADDR=172.28.0.10:9090` + `PCA_METRICS_ALLOW_PRIVATE_BIND=true` on internal `ops_net`.

### 1.3 Launch Profile A — Local BYOR Staging ([`docker-compose.byor.yml`](../../infra/compose/docker-compose.byor.yml) + [`Caddyfile.local`](../../infra/caddy/Caddyfile.local))

```bash
# Linux / macOS
docker compose --env-file infra/compose/.env.byor.local \
  -f infra/compose/docker-compose.byor.yml up -d --build
docker compose --env-file infra/compose/.env.byor.local \
  -f infra/compose/docker-compose.byor.yml ps
```
```powershell
# Windows PowerShell 5.1
docker compose --env-file infra\compose\.env.byor.local `
  -f infra\compose\docker-compose.byor.yml up -d --build
docker compose --env-file infra\compose\.env.byor.local `
  -f infra\compose\docker-compose.byor.yml ps
```

Confirm BYOR resource ceilings, graceful `SIGTERM` shutdown behavior (`relay-server` intercepts `SIGTERM`/`SIGINT` to drain sockets and cleanly close SQLite WAL before exit), and zero-tax logging driver:
```bash
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"
# Expected: relay-server <= 512 MiB cap (typical idle 15-40 MiB), caddy <= 128 MiB cap,
# pdf-sanitizer-worker 0 MiB idle (profile-gated `--profile pdf-worker`, invoked on-demand).
```

### 1.4 Launch Profile B — Local Self-Hosted PostgreSQL + Observability Staging with Live PostgreSQL 16+ TLS (`ADR-0008` — [`docker-compose.postgres-observability.yml`](../../infra/compose/docker-compose.postgres-observability.yml))

> [!IMPORTANT]
> **Self-Hosted PostgreSQL + Observability Stack (`ADR-0008`, `PHASE_5_SLICE_52_DUAL_STORAGE_CONTRACT.md` §3–§5.5):** [`docker-compose.postgres-observability.yml`](../../infra/compose/docker-compose.postgres-observability.yml) runs `relay-server` directly against **live self-hosted `PostgreSQL 16.8` (`sqlx::PgPool` + `tls-rustls-ring-webpki`)** over TLS `>= 1.2` on internal `db_net`, alongside the edge (`caddy`), internal RFC1918 `ops_net` (`172.28.0.10:9090`) `/metrics` scraping, [`otel-collector.yaml`](../../infra/compose/otel-collector.yaml) (Stage-2 R3.3 redaction), `victorialogs` (`30d` retention), `prometheus` (UI strictly on host loopback **`http://127.0.0.1:9091`**), and [`alerts/slo_rules.yml`](../../infra/compose/alerts/slo_rules.yml). Because Docker service hostname `postgres` is non-loopback, `relay-server`'s fail-closed boot gate (`validate_database_url_policy`, `SEC-P5S2-SPEC-01`) **rejects** plaintext PostgreSQL connections! *(Optional `clamav/clamav:1.5.5-debian13-slim` with bundled signatures, `CLAMAV_NO_FRESHCLAMD=true`, connected on isolated `internal: true` `scan_net` alongside `relay-server`, is gated behind `--profile scan` for `>= 4 GB` RAM hosts.)*

#### Step 1.4.1 — Provision Local Staging PostgreSQL TLS `>= 1.2` Certificates (Isolated Gitignored Directories under `infra/compose/certs/`)

Root `.gitignore` excludes `infra/compose/certs/`, `*.key`, `*.pem`, and `*.srl` (`SEC-P5S2-SPEC-05`) so local staging certificates and private keys **never** enter Git. Strictly isolate the **public CA certificate** (`infra/compose/certs/postgres-ca/pg-ca.crt`, mounted `:ro` into `relay-server`) from PostgreSQL's **server key material** (`infra/compose/certs/postgres/server.{crt,key}`, mounted `:ro` strictly into `postgres`), generating a server cert with SAN `DNS:postgres` (required for `sslmode=verify-full` hostname verification):

```bash
# Linux / macOS — provision strictly into two isolated gitignored directories under infra/compose/certs/
#   1. infra/compose/certs/postgres/     -> server.crt + server.key ONLY (mounted :ro on `postgres`)
#   2. infra/compose/certs/postgres-ca/  -> pg-ca.crt ONLY (mounted :ro on `relay-server` at /etc/pca/certs:ro)
# (Zero real production keys; remove ca.key immediately after signing!)
mkdir -p infra/compose/certs/postgres infra/compose/certs/postgres-ca
chmod 700 infra/compose/certs/postgres
chmod 755 infra/compose/certs/postgres-ca

# 1. Local staging CA (`infra/compose/certs/postgres-ca/pg-ca.crt`; temp signing key in postgres/ca.key)
#    Explicit X.509 v3 CA extensions (`CA:TRUE`, `keyCertSign`) are required by `rustls-webpki` (`sslmode=verify-full`)
#    across macOS LibreSSL and minimal OpenSSL configs (`CR-P5S2-02`).
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
  -keyout infra/compose/certs/postgres/ca.key \
  -out infra/compose/certs/postgres-ca/pg-ca.crt \
  -subj "/CN=PCA Staging Postgres CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. PostgreSQL server key & CSR (`server.key`, `server.crt` with SAN DNS:postgres)
openssl req -newkey rsa:4096 -nodes \
  -keyout infra/compose/certs/postgres/server.key \
  -out infra/compose/certs/postgres/server.csr \
  -subj "/CN=postgres"
cat > infra/compose/certs/postgres/server-ext.cnf <<'EOF'
subjectAltName=DNS:postgres,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl x509 -req -in infra/compose/certs/postgres/server.csr \
  -CA infra/compose/certs/postgres-ca/pg-ca.crt \
  -CAkey infra/compose/certs/postgres/ca.key -CAcreateserial \
  -out infra/compose/certs/postgres/server.crt -days 365 -sha256 \
  -extfile infra/compose/certs/postgres/server-ext.cnf

# 3. Lock down host permissions & remove CSR/temp files + CA private key (keep ONLY pg-ca.crt in postgres-ca/!)
chmod 600 infra/compose/certs/postgres/server.key
chmod 644 infra/compose/certs/postgres/server.crt infra/compose/certs/postgres-ca/pg-ca.crt
rm -f infra/compose/certs/postgres/server.csr infra/compose/certs/postgres/server-ext.cnf \
      infra/compose/certs/postgres-ca/pg-ca.srl infra/compose/certs/postgres/ca.key

# Verify git status remains 100% clean of certs/keys!
git status --short infra/compose/certs/
```
*(Windows PowerShell 5.1: run the identical `openssl` generation inside an ephemeral `alpine:3.21` container mounting `"${PWD}\infra\compose\certs:/certs"` or via Git Bash `openssl`, ensuring `infra\compose\certs\postgres-ca\pg-ca.crt` contains ONLY the public CA certificate, `infra\compose\certs\postgres\server.{crt,key}` contains the server keypair, `ca.key` is removed, and `git status --short` stays clean.)*

**How PostgreSQL + Observability Compose Enforces Safe `0600` UID `70` Key Handling & `verify-full` TLS:**
- **`postgres` Container (`/tmp/pg-tls` Copy Pattern):** `postgres:16.8-alpine` runs as UID `70` (`postgres`) and refuses TLS startup if `server.key` is world/group-readable (`> 0600`) or owned by a mismatched UID (common on Windows/macOS Docker Desktop bind mounts). Accordingly, `docker-compose.postgres-observability.yml` mounts `${PCA_PG_TLS_DIR:-./certs/postgres}` **read-only (`:ro`)** at `/etc/pca/pg-tls:ro`, copies `server.crt` and `server.key` at startup into a container-local `0700` tmpfs directory **`/tmp/pg-tls`** owned strictly by **`70:70`** with **`chmod 0600 /tmp/pg-tls/server.key`**, and starts PostgreSQL with `ssl=on`, **`ssl_min_protocol_version=TLSv1.2`**, `ssl_cert_file=/tmp/pg-tls/server.crt`, and `ssl_key_file=/tmp/pg-tls/server.key` (zero world-readable private keys!).
- **`relay-server` Container (Isolated CA-Only Directory Mount + `verify-full`):** `relay-server` mounts the dedicated CA-only directory `${PCA_PG_CA_DIR:-./certs/postgres-ca}` strictly read-only at **`/etc/pca/certs:ro`** inside its `FROM scratch` image (exposing `/etc/pca/certs/pg-ca.crt` with zero access to `postgres/server.key`!). Using pure-Rust `sqlx` (`tls-rustls-ring-webpki`, zero OpenSSL, zero OS `/etc/ssl/certs` dependency), configure `.env.postgres-observability.local` with:
  ```dotenv
  # Strictly zero real passwords/keys in Git — replace <REDACTED_SECRET> only in untracked .env.postgres-observability.local!
  PCA_PG_TLS_DIR=./certs/postgres
  PCA_PG_CA_DIR=./certs/postgres-ca
  PCA_DATABASE_URL=postgres://pca_relay:<REDACTED_SECRET>@postgres:5432/pca_relay?sslmode=verify-full&sslrootcert=/etc/pca/certs/pg-ca.crt
  ```

#### Step 1.4.2 — Built-In Server-Side `pg_hba.conf` Hardening (`SEC-P5S2-SPEC-05`, `CR-P5S2-01`)

In addition to `relay-server`'s client-side fail-closed TLS boot gate, [`docker-compose.postgres-observability.yml`](../../infra/compose/docker-compose.postgres-observability.yml) enforces server-side TLS-only authentication **out of the box** (zero manual copy or reload required) by mounting tracked `infra/compose/pg_hba.conf` read-only into `postgres`, copying it alongside the server keypair into `/tmp/pg-tls/pg_hba.conf` (`70:70`, `chmod 0600`), and starting PostgreSQL with **`-c hba_file=/tmp/pg-tls/pg_hba.conf`**:

```conf
# Tracked `infra/compose/pg_hba.conf` (enforced automatically via `-c hba_file=/tmp/pg-tls/pg_hba.conf`)
# 1. Local Unix socket (`/run/postgresql`): `pg_isready -U pca_relay -d pca_relay` probes readiness
#    without password auth, while `local all all scram-sha-256` protects interactive local `psql`.
local   all             all                                     scram-sha-256
# 2. Unconditionally reject 100% of plaintext non-TLS TCP connections (IPv4 + IPv6)
hostnossl all           all             0.0.0.0/0               reject
hostnossl all           all             ::/0                    reject
# 3. Allow TLS >= 1.2 connections strictly from internal `db_net` (`samenet`) using SCRAM-SHA-256
hostssl   all           all             samenet                 scram-sha-256
```

Steps 1.4.1 -> 1.4.2 -> 1.4.3 therefore execute verbatim with zero manual `pg_hba.conf` edits or container reloads.

#### Step 1.4.3 — Bring Up Self-Hosted PostgreSQL + Observability Profile B & Verify Live TLS `>= 1.2` + `pg_hba.conf` Enforcement

```bash
# Linux / macOS (bring down BYOR first if binding ports 8080/8081 on same Docker Desktop host)
docker compose --env-file infra/compose/.env.byor.local \
  -f infra/compose/docker-compose.byor.yml down

docker compose --env-file infra/compose/.env.postgres-observability.local \
  -f infra/compose/docker-compose.postgres-observability.yml up -d --build
docker compose --env-file infra/compose/.env.postgres-observability.local \
  -f infra/compose/docker-compose.postgres-observability.yml ps
```
```powershell
# Windows PowerShell 5.1
docker compose --env-file infra\compose\.env.byor.local `
  -f infra\compose\docker-compose.byor.yml down

docker compose --env-file infra\compose\.env.postgres-observability.local `
  -f infra\compose\docker-compose.postgres-observability.yml up -d --build
docker compose --env-file infra\compose\.env.postgres-observability.local `
  -f infra\compose\docker-compose.postgres-observability.yml ps
```

Verify active PostgreSQL TLS `>= 1.2` connections and server-side plaintext rejection:
```bash
# Confirm active relay-server connections use TLS >= 1.2 (`ssl = t`, `version` TLSv1.2 or TLSv1.3);
# prompts interactively for SCRAM-SHA-256 password (never pass real passwords via CLI argv!):
docker compose --env-file infra/compose/.env.postgres-observability.local \
  -f infra/compose/docker-compose.postgres-observability.yml exec postgres \
  psql -U pca_relay -d pca_relay -c \
  "SELECT datname, usename, ssl, version, cipher FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE usename = 'pca_relay';"

# Confirm plaintext TCP (`sslmode=disable`) is rejected immediately before auth by `hostnossl all all 0.0.0.0/0 reject`:
docker compose --env-file infra/compose/.env.postgres-observability.local \
  -f infra/compose/docker-compose.postgres-observability.yml exec -T postgres \
  psql "host=127.0.0.1 port=5432 dbname=pca_relay user=pca_relay sslmode=disable" -c "SELECT 1;"
# Expected: non-zero exit ("pg_hba.conf rejects connection ... no encryption")
```

Validate Prometheus alert rules syntax against [`infra/compose/alerts/slo_rules.yml`](../../infra/compose/alerts/slo_rules.yml):
```bash
docker run --rm --entrypoint promtool \
  -v "$(pwd)/infra/compose/alerts:/alerts:ro" \
  prom/prometheus:v3.2.1 check rules /alerts/slo_rules.yml
# Expected: SUCCESS: 6 rules found (0 errors).
```
*(In PowerShell 5.1, replace `$(pwd)` with `${PWD}\infra\compose\alerts:/alerts:ro`.)*

### 1.5 Mandatory Local Verification Probes (All 5 Must Pass)

With [`infra/caddy/Caddyfile.local`](../../infra/caddy/Caddyfile.local) active (bound strictly to host loopback `127.0.0.1`), Caddy serves the Primary Relay + Web Companion on **`http://127.0.0.1:8080`** and the Isolated Blossom Media Origin on **`http://127.0.0.1:8081`** (forwarding `Host: media.localhost` to `relay-server:8080`). *(Use `curl.exe` in Windows PowerShell 5.1 rather than the `Invoke-WebRequest` alias `curl`!)*

#### Check 1: Internal `/healthz` & `/readyz` Probes (`relay-server`)
```bash
# Native FROM-scratch healthcheck binary flag (no curl/wget inside relay-server image!)
# Always pass `--env-file` so required `${VAR:?}` checks in Compose never fail:
docker compose --env-file infra/compose/.env.byor.local \
  -f infra/compose/docker-compose.byor.yml exec -T relay-server /relay-server --healthcheck
# Expected exit code: 0 (for PostgreSQL + Observability profile, substitute `.env.postgres-observability.local` & `docker-compose.postgres-observability.yml`)

# Direct container-network check (when running relay-server locally on 127.0.0.1:8080 without Caddy):
curl -sfS http://127.0.0.1:8080/healthz
# Expected 200 OK: {"status":"live"}

curl -sfS http://127.0.0.1:8080/readyz
# Expected 200 OK: {"status":"ready","redaction_halt":false,"flags_active_count":...,"db_backend":"sqlite"|"postgres"}
# On dependency or redaction-halt failure -> 503: {"status":"not_ready","redaction_halt":true|false,...,"db_backend":"sqlite"|"postgres"}
# Assert ZERO DB URLs, ZERO pubkeys, ZERO member counts, ZERO secrets in response body!
```
*(Legacy aliases `GET /health/live` and `GET /health/ready` remain live and return identical responses.)*

#### Check 2: Loopback / Internal `ops_net` Zero-PII `/metrics` Verification
```bash
# On Self-Hosted PostgreSQL + Observability profile (Prometheus UI bound strictly to host loopback 127.0.0.1:9091):
curl -sfS "http://127.0.0.1:9091/api/v1/targets" | grep '"health":"up"'
curl -sfS "http://127.0.0.1:9091/api/v1/query?query=pca_telemetry_redaction_halt"
curl -sfS "http://127.0.0.1:9091/api/v1/query?query=pca_feature_flag_enabled"

# Or inspect raw Prometheus text format directly from inside internal ops_net (172.28.0.10:9090):
# Expected Content-Type: text/plain; version=0.0.4; charset=utf-8
#   pca_telemetry_redaction_halt 0
#   pca_ws_active_connections 0
#   pca_ws_unauth_connections 0
#   pca_ws_active_subscriptions 0
#   pca_pos_display_active_sessions 0
#   pca_feature_flag_enabled{flag="FF_BLOSSOM_UPLOADS_ENABLED"} 1
#   pca_build_info{db_backend="postgres"} 1   # (`"sqlite"` on BYOR SQLite WAL)
# Assert ZERO pubkeys, ZERO IP addresses, ZERO URLs, ZERO dynamic user labels!
```
Confirm fail-closed metrics bind guard: attempting to launch `relay-server` with `PCA_METRICS_BIND_ADDR=0.0.0.0:9090` (with `PCA_METRICS_ALLOW_PRIVATE_BIND` unset/`false`) or any public routable IP MUST exit non-zero (`RELAY_FAIL_CLOSED_MISCONFIGURED`).

#### Check 3: External Caddy `404` Blocking on `/metrics`, `/readyz`, `/health*` & Cross-Origin Routes
```bash
# Primary Relay origin (http://127.0.0.1:8080) MUST hard-block probes, metrics, AND Blossom routes:
for path in /metrics /readyz /healthz /health/ready /health/live /blossom/upload; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:8080${path}")
  echo "127.0.0.1:8080${path} -> HTTP ${code} (expected: 404)"
  test "${code}" = "404"
done

# Isolated Blossom media origin (http://127.0.0.1:8081) MUST hard-block WS, API, Web, probes & metrics:
for path in / /ws /api/v1/handles/personal /app/ /metrics /readyz /healthz; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:8081${path}")
  echo "127.0.0.1:8081${path} -> HTTP ${code} (expected: 404)"
  test "${code}" = "404"
done
```
```powershell
# Windows PowerShell 5.1 equivalent (uses curl.exe)
foreach ($p in @("/metrics","/readyz","/healthz","/health/ready","/health/live","/blossom/upload")) {
  $code = & curl.exe -s -o NUL -w "%{http_code}" "http://127.0.0.1:8080$p"
  Write-Host "127.0.0.1:8080$p -> HTTP $code (expected: 404)"
  if ($code -ne "404") { throw "FAIL: expected 404 for $p, got $code" }
}
foreach ($p in @("/","/ws","/api/v1/handles/personal","/app/","/metrics","/readyz","/healthz")) {
  $code = & curl.exe -s -o NUL -w "%{http_code}" "http://127.0.0.1:8081$p"
  Write-Host "127.0.0.1:8081$p -> HTTP $code (expected: 404)"
  if ($code -ne "404") { throw "FAIL: expected 404 on media origin for $p, got $code" }
}
```

#### Check 4: HTTP CSP, Referrer-Policy, `NIP-11` & Isolated Media Origin Headers (Closes `OPS-P4S6-04` #1)
```bash
# 1. Inspect Web Companion HTTP response headers on local primary origin (127.0.0.1:8080):
curl -sI "http://127.0.0.1:8080/app/"
# Assert exact required headers:
#   Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
#   Referrer-Policy: no-referrer
#   X-Content-Type-Options: nosniff
#   Permissions-Policy: geolocation=(), microphone=(), camera=(), interest-cohort=()

# 2. Verify NIP-11 Directory Card on local primary origin (127.0.0.1:8080):
curl -s -H "Accept: application/nostr+json" "http://127.0.0.1:8080/"
# Assert: auth_required=true, restricted_writes=true, nip42_max_skew_seconds=300,
#         blossom_url="https://media.localhost" (distinct host), exact 7-field non-PII directory_card.

# 3. Verify unauthenticated Blossom read on isolated media origin (:8081) fails closed
#    (HTTP 401 Unauthorized + JSON error {"error":"RELAY_AUTH_CHALLENGE_FAILED"} and 0 media payload bytes;
#     do NOT assert Content-Length: 0 — the JSON error body itself is ~41 bytes!).
#    Note: Authenticated BUD-11 Blossom GET/DELETE MUST target `/blossom/<sha256>` (matching `relay-server`'s
#    signed `u`-tag path verification in `services/relay-server/src/ws_transport/mod.rs`).
curl -sS -i "http://127.0.0.1:8081/blossom/<SYNTHETIC_CLASS_B1_SHA256>"
# Expected: HTTP/1.1 401 Unauthorized, body: {"error":"RELAY_AUTH_CHALLENGE_FAILED"} (0 media payload bytes),
#           X-Content-Type-Options: nosniff, Content-Security-Policy: default-src 'none'; sandbox,
#           Referrer-Policy: no-referrer.

# 4. Verify NEG-02 fail-closed WS auth on local primary origin (:8080):
#    - Unauthenticated `["REQ","probe-neg02",{"limit":5}]` MUST return
#      `["CLOSED","probe-neg02","auth-required: RELAY_AUTH_CHALLENGE_FAILED"]` with strictly 0 EVENT frames.
#    - Non-member NIP-42 `["AUTH",<kind:22242>]` MUST return
#      `["OK","<id>",false,"restricted: RELAY_MEMBERSHIP_DENIED"]` and immediately close the socket.
```

#### Check 5: Jailed `--network=none` `pdf-sanitizer-worker` Invocation (`SEC-P3-03`)
Invoke the jailed `--network=none` worker via Compose `--profile pdf-worker` (always passing `--env-file`, or standalone `docker run` strictly enforcing [`infra/pdf-sandbox/Dockerfile:2-5`](../../infra/pdf-sandbox/Dockerfile#L2-L5) and [`infra/seccomp/pdf-worker.json`](../../infra/seccomp/pdf-worker.json)):

```bash
# Preferred Compose invocation (applies network_mode: none, read_only, cap_drop: ALL, seccomp, 256m, 65534:65534):
docker compose --env-file infra/compose/.env.byor.local \
  -f infra/compose/docker-compose.byor.yml --profile pdf-worker build pdf-sanitizer-worker

# 1. Negative test — hostile /JavaScript PDF MUST fail closed (exit != 0, 0 stdout bytes, JSON error on stderr):
printf '%%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%%%EOF\n' | \
  docker compose --env-file infra/compose/.env.byor.local \
    -f infra/compose/docker-compose.byor.yml --profile pdf-worker \
    run --rm -T pdf-sanitizer-worker > /tmp/bad_out.pdf
# Expected: exit code != 0, stderr: {"error":"BLOSSOM_MIME_REJECTED"}, /tmp/bad_out.pdf size == 0 bytes!

# 2. Positive test — valid static Educator Classroom PDF MUST exit 0 and emit sanitized static %PDF- bytes:
docker compose --env-file infra/compose/.env.byor.local \
  -f infra/compose/docker-compose.byor.yml --profile pdf-worker \
  run --rm -T pdf-sanitizer-worker < path/to/clean_static_lesson.pdf > /tmp/sanitized_lesson.pdf
# Expected: exit code 0, head -c 5 /tmp/sanitized_lesson.pdf == "%PDF-"

# Equivalent standalone OCI invocation (when running outside Compose):
docker run --rm -i --network=none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges:true \
  --security-opt "seccomp=$(pwd)/infra/seccomp/pdf-worker.json" \
  --memory=256m --cpus=0.5 --tmpfs /tmp:size=64m,noexec,nosuid --user 65534:65534 \
  pca-pdf-sanitizer-worker:local < path/to/clean_static_lesson.pdf > /tmp/sanitized_lesson.pdf
```
*(On Windows PowerShell 5.1, replace `$(pwd)` with `${PWD}` and pipe raw binary PDFs via `cmd /c "type clean_static_lesson.pdf | docker compose --env-file infra\compose\.env.byor.local -f infra\compose\docker-compose.byor.yml --profile pdf-worker run --rm -T pdf-sanitizer-worker > sanitized_lesson.pdf"` to avoid PowerShell text-encoding corruption of binary streams.)*

### 1.6 Stage 6 Dual-Storage Parity & Reversible Rollback Drill (`just test-storage-parity` — Closes `OPS-P4S6-04` #3)

While default Stage 3 R3 CI (`just verify-r3-gate` / `SQLX_OFFLINE=true cargo test --workspace --offline`) remains **100% offline** with `0` running PostgreSQL daemon and `0` `.sqlx/` macro cache, **Slice 5.2** activates the portable Stage 6 dual-storage parity gate across Windows PowerShell, macOS, and Linux (`scripts/test_storage_parity.mjs` + `services/relay-server/tests/storage_parity_tests.rs`):

```powershell
# Run from repository root (Windows PowerShell 5.1, macOS, or Linux — requires Docker running, or pre-set PCA_TEST_POSTGRES_URL)
just test-storage-parity
```

**What `just test-storage-parity` Executes & Enforces (`PHASE_5_SLICE_52_DUAL_STORAGE_CONTRACT.md` §4–§5.4):**
1. **Ephemeral Loopback PostgreSQL 16.8 Lifecycle (`SEC-P5S2-SPEC-05`):** Launches an ephemeral loopback-only `postgres:16.8-alpine` container bound strictly to `127.0.0.1:<port>:5432` (or connects to a pre-provisioned CI `PCA_TEST_POSTGRES_URL`), injects a random ephemeral `POSTGRES_PASSWORD` strictly via child-process `env` (**zero CLI `argv` exposure, zero DSN logging**), enforces **`PCA_REQUIRE_LIVE_POSTGRES=1`** (fail-closed — live Postgres tests can never silently skip), isolates every parallel Rust test in a validated `^test_[a-z0-9_]{1,48}$` schema, and tears down the container cleanly in a `finally` block. *(Set `PCA_POSTGRES_IMAGE=postgres:16.8-alpine@sha256:<RESOLVED_DIGEST>` in Staging/CI to pin the exact manifest digest.)*
2. **Pillar 1 — Full `NEG-01`–`NEG-18` Wire, Security & Ops Parity:** Executes identical assertions against BOTH file-backed **SQLite WAL** and live **PostgreSQL 16+**: `NIP-42` `±300s` (`NEG-02`), `NIP-29` `h`+`d`-tag ACLs & live revocation (`NEG-13`), `NIP-70`, `NIP-04` ban, `NIP-40`, `NIP-99` A1/A5 caps, Class A/B-1/B-2 Blossom + live DB-level `CHECK (storage_class != 'B-2' OR uploader_pubkey IS NULL)` constraint rejection, Mode A handles / `rename_count_30d` (`INT4`) / `kind:9735` zap dedup, 2nd-screen POS, dynamic `/readyz` & `/metrics` `db_backend` (`"sqlite"` vs. `"postgres"`), file-backed reopen idempotency, all `11+` fail-closed `validate_database_url_policy` bypass & zero-password-echo tests (`SEC-P5S2-SPEC-01`), and a static source scan proving **`0` `.down.sql` references** anywhere under `services/relay-server/src/**`.
3. **Pillar 2 — Drill-Only Reversible `.down.sql` Migration Rollback Check (`migrations/relay_{postgres,sqlite}/*.down.sql`):** Exercises `0001` -> `0002` -> `N-1` expand-and-contract `0001`-era query compatibility -> `0002.down.sql` -> `0002.up` -> `0001.down.sql` -> `0001` + `0002` + live `CHECK` constraint verification on both engines. **`.down.sql` scripts are strictly for Stage 6 CI & Staging drills and are NEVER embedded or auto-executed in production** (routine `< 60 s` `R3.6` rollback runs binary `N-1` cleanly on expanded schema `N`).
4. **Pillar 3 — Immutable Tombstone Ledger Non-Resurrection (`NEG-11`):** Seeds & purges an event + Blossom blob, restores a pre-purge snapshot with Tombstone Ledger replay, and asserts **`0` resurrected events, `0` resurrected blobs**, and re-upload rejection on both engines.
5. **Pillar 4 — Cross-Engine Sovereign Exit Export Round-Trip (`Self-Hosted PostgreSQL 16+ -> Fresh BYOR SQLite WAL`):** Exports a full signed `SovereignExportBundle` from live PostgreSQL 16+ and imports it into a fresh BYOR SQLite WAL node (plus reverse sanity check), asserting `100%` BIP-340 Schnorr signatures, `audit_log_chain` hash continuity, `uploader_pubkey == null` on Class B-2, `0` Tombstone/denylist resurrections, and byte-for-byte canonical re-export parity!

### 1.7 PR 5.3b Opt-In Staging Wallet (`live-spark-sdk`) Operational Rules (`SEC-P3-05`, `CR-P3-07`)

Per Human Operator Option **B-1 + A2** approval (`2026-12-15`), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md) §4.1 #2, and [`PHASE_5_SLICE_53_LIVE_TLS_AND_SPARK_CONTRACT.md`](../architecture/PHASE_5_SLICE_53_LIVE_TLS_AND_SPARK_CONTRACT.md) Part B (`breez/spark-sdk` `0.29.0`, immutable SHA `9deac1b8ec7bfd338d59b66618ff0be1d26ae16c`, `default-features = false, features = ["sqlite"]`):
- **Strict `Network::Regtest` Lock in Staging (`0` Real Mainnet Sats):** Enabling `--features live-spark-sdk` hard-locks Staging builds to **`Network::Regtest`** (`bcrt1` / `sparkrt1` / `lnbcrt`, hard-rejecting Mainnet `bc1`/`1`/`3`/`spark1`/`lnbc` targets). `Network::Mainnet` is compile-time isolated behind a separate `live-spark-mainnet` feature that remains **OFF** until explicit Human Operator Slice 5.4 Production Go-Live Sign-Off (`GC5-10`). All non-Bitcoin / stablecoin / cross-chain / external-parser / RTSync / default-`breez.tips` fields are hard-disabled in `LiveSparkConfig`.
- **Runtime-Only `PCA_BREEZ_API_KEY` (`CR-P3-07`):** Templates use `<REDACTED_SECRET>` strictly; **`0` API keys** ever enter Git, `Cargo.toml`, or `.github/workflows/ci.yml`. Staging `Network::Regtest` connects with **or** without `PCA_BREEZ_API_KEY`; `Network::Mainnet` fails closed (`WalletSspUnreachable`) if no runtime key is provided, preserving `100%` reproducible FOSS builds and `NIP-47` NWC (`NIP-44`-only) exit parity.
- **Verification via `just check-spark-bitcoin-only` (`0` `protoc` in Default R3):** Because `breez/spark-sdk` compiles protobuf definitions importing well-known `google/protobuf/*.proto` schemas via `tonic_build`, run `just check-spark-bitcoin-only` on Linux or inside an isolated Linux Docker container with **`protobuf-compiler` + `libprotobuf-dev`** installed (CI runs this in dedicated parallel **Job 2b `rust-live-spark-bitcoin-only`** so Job 2 NEVER installs `protoc`, while Job 2 runs `cargo-deny --all-features --locked` with `0` `protoc`), leaving Windows hosts and default `just verify-r3-gate` strictly **`0`-`protoc` and `100% --offline`**:
  ```bash
  # Linux host or isolated Linux Docker container with `protobuf-compiler` + `libprotobuf-dev` installed:
  just check-spark-bitcoin-only
  ```

---

## Track 2 — Sovereign BYOR VPS (`$5–$10/mo`, `1–2 GB` RAM) & Start9 / Umbrel Packaging

Per Human Operator Decision **A1** and [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md) §1, Pilot #1 promotes from local Docker Desktop to a sovereign commodity Linux VPS (100% FOSS/OCI-portable, zero cloud vendor lock-in).

### 2.1 Reference Hardware Envelope & Base Host Hardening
- **Recommended Pilot #1 Node (Hetzner Cloud `€4–€5/mo`):**
  - **`CAX11` (ARM64):** `2 vCPU`, `4 GB RAM`, `40 GB NVMe SSD` (~`€3.79–€4.50/mo`) — comfortably fits `BYOR_REFERENCE_NODE_ENVELOPE` with optional `--profile scan-4gb` headroom.
  - **`CX22` (x86_64):** `2 vCPU`, `4 GB RAM`, `40 GB NVMe SSD` (~`€4.35–€5.00/mo`).
  - **Minimum Supported BYOR Floor (`BYOR_REFERENCE_NODE_ENVELOPE`):** `1–2 vCPU`, `1–2 GB RAM`, `20–40 GB SSD` (any regional African/Kenyan/Burundian/Pakistani KVM VPS, DigitalOcean/Vultr `$6/mo`, or owned `$60` Raspberry Pi 4/5).
- **Base OS Hardening (Ubuntu 24.04 LTS / Debian 12):**
  1. Enable automatic security updates (`apt-get install -y unattended-upgrades` + `dpkg-reconfigure -plow unattended-upgrades`).
  2. Disable SSH password auth and root password login (`/etc/ssh/sshd_config`: `PasswordAuthentication no`, `PermitRootLogin prohibit-password`).
  3. Enable NTP/chrony (`timedatectl status` -> `System clock synchronized: yes`) — critical for `NIP42_MAX_SKEW_SECONDS = 300`!
  4. Configure host firewall (`ufw` / `nftables`) fail-closed:
     ```bash
     ufw default deny incoming
     ufw default allow outgoing
     ufw allow 22/tcp    # Restrict to operator IP/WireGuard where possible
     ufw allow 80/tcp    # ACME HTTP-01 + automatic HTTPS redirect
     ufw allow 443/tcp   # Caddy TLS >= 1.2/1.3 (HTTPS + WSS)
     ufw enable
     # Ports 8080 (relay-server), 9090 (metrics), 5432 (postgres) MUST stay DENIED externally!
     ```

### 2.2 Exact DNS Records (Strict Origin Isolation)

Configure the following **DNS-only** records (do **NOT** enable third-party TLS-terminating CDN proxies that break long-lived `NIP-42` WebSockets or inspect Class B-1 private traffic):

| DNS Record | Type | Target | TTL | Purpose & Isolation Invariant |
|---|---|---|---|---|
| `relay.<domain>` | `A` (+ optional `AAAA`) | `<VPS_PUBLIC_IP>` | `300s` *(lower to `60s` 24h before migration)* | Primary Nostr `wss://` Relay, `NIP-11`, `/.well-known/nostr.json`, Mode A `/.well-known/lnurlp/*`, `/api/v1/*`, and static SRI Web Companion. Hard-blocks `/blossom/*`, `/metrics`, `/readyz`, `/health*` (`404`). |
| `media.<domain>` | `A` (+ optional `AAAA`) | `<VPS_PUBLIC_IP>` | `300s` | **Mandatory distinct isolated Blossom media origin** (`PCA_BLOSSOM_URL=https://media.<domain>`). Authenticated `BUD-11` Blossom `GET`/`DELETE` MUST target `/blossom/<sha256>` (signed `u`-tag path bound in `relay-server`; bare BUD-01 `/<64-hex>` rewrites to `/blossom/<sha256>` for public Class A reads). Enforces `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Referrer-Policy: no-referrer`, and `Cache-Control: private, no-store` on Class B-1/B-2. Hard-blocks `/ws`, `/api/v1/*`, `/metrics`, `/readyz` (`404`). |
| `push.<domain>` *(Optional)* | `A` (+ optional `AAAA`) | `<VPS_PUBLIC_IP>` | `300s` | Only when `--profile push` is enabled (`PCA_NTFY_HOST`, self-hosted UnifiedPush distributor for de-Googled Android `foss` APKs). |

Verify DNS propagation before starting Caddy ACME issuance:
```bash
dig +short A relay.<domain>
dig +short A media.<domain>
```

### 2.3 Zero-Secret `.env` Setup on Sovereign VPS (`/etc/pca/.env.byor`)

Create `/etc/pca/.env.byor` (`chown root:root`, `chmod 600`) strictly using your community's public values and `<REDACTED_SECRET>` placeholders injected exclusively on the live host (never copied into Git):

```dotenv
# /etc/pca/.env.byor — chmod 600, NEVER commit to Git!
# Immutable @sha256: digests resolved via `docker buildx imagetools inspect` (§2.4)
PCA_RELAY_IMAGE=<REGISTRY>/pca-relay-server@sha256:<PINNED_64_HEX_DIGEST>
PCA_PDF_WORKER_IMAGE=<REGISTRY>/pca-pdf-sanitizer-worker@sha256:<PINNED_64_HEX_DIGEST>
PCA_CADDY_IMAGE=caddy@sha256:<PINNED_64_HEX_DIGEST>
PCA_CADDYFILE=../caddy/Caddyfile

# Strict Origin Isolation (MUST be distinct FQDNs!)
PCA_RELAY_HOST=relay.<domain>
PCA_MEDIA_HOST=media.<domain>
PCA_CANONICAL_WSS_URL=wss://relay.<domain>
PCA_BLOSSOM_URL=https://media.<domain>

# Community Identity (Zero-GPS 7-Field Directory Card — always quote space-containing values)
PCA_COMMUNITY_SLUG=<community-slug>
PCA_COMMUNITY_NAME="Kijiji Community"
PCA_WELCOME_SUMMARY="Closed Bitcoin circular economy community."
PCA_LOCAL_CURRENCY=KES

# Persistence (BYOR SQLite WAL — Docker named volume `relay_data` mounted at /var/lib/pca)
PCA_DATABASE_URL=sqlite:///var/lib/pca/relay.db
PCA_BIND_ADDR=0.0.0.0:8080
# Compose already pins `PCA_TRUSTED_PROXY_IP` directly to Caddy's static `edge_net` IP
# (`172.29.0.2` in `docker-compose.byor.yml`, `172.30.0.2` in `docker-compose.postgres-observability.yml`).
# Set explicitly ONLY on custom bare-metal / external reverse-proxy topologies (reads rightmost X-Forwarded-For hop only, ignores X-Real-IP):
# PCA_TRUSTED_PROXY_IP=<CADDY_STATIC_EDGE_NET_IP>

# Mandatory 7-Point Fail-Closed Boot Invariants (NEVER weaken!)
REQUIRE_RELAY_MEMBERSHIP=true
NIP42_ENFORCE_READ=true
NIP42_ENFORCE_WRITE=true
REJECT_LEGACY_NIP04=true
PCA_RATE_LIMITER_ENABLED=true
OWNER_PUBKEY=<OWNER_PUBKEY_64_HEX_LOWERCASE>

# BYOR Zero-Tax Observability (leave PCA_METRICS_BIND_ADDR unset for 0 MB extra RAM)
# PCA_METRICS_BIND_ADDR=127.0.0.1:9090
# PCA_METRICS_ALLOW_PRIVATE_BIND=false

# Runtime Emergency Kill Switches (strict "true"|"false")
FF_BLOSSOM_UPLOADS_ENABLED=true
FF_INT06_STRICT_QUARANTINE=false
FF_POS_DISPLAY_ENABLED=true
FF_MERCHANT_DISCOUNT_PUBLISH=true
FF_PUSH_BRIDGE_ENABLED=true
FF_CLASSROOM_FEDERATED_SYNC=true
FF_PUBLIC_NOSTR_SCOPE_ENABLED=true
FF_FIAT_RATE_SECONDARY_ONLY=false

# Off-Host Encrypted Backup Credentials (isolated split-KEK; NEVER stored inside DB volume)
RESTIC_REPOSITORY=s3:https://<offhost-s3-endpoint>/<bucket-name>
RESTIC_PASSWORD=<REDACTED_SECRET>
AWS_ACCESS_KEY_ID=<REDACTED_SECRET>
AWS_SECRET_ACCESS_KEY=<REDACTED_SECRET>

# Optional Slice 5.3b Opt-In Spark Runtime Key (Network::Regtest in Staging works with or without key; Mainnet requires runtime key; omit on pure NWC/Mode-A)
# Note: `services/relay-server` is strictly zero-custody and ignores `PCA_BREEZ_API_KEY` (supplied exclusively to client/wallet runtimes).
# PCA_BREEZ_API_KEY=<REDACTED_SECRET>
```

### 2.4 Mandatory `@sha256:` Image Digest Pinning Prior to Staging / Prod Deploy (`R3.6`)

Mutable image tags (`:latest`, `:2-alpine`, `:v0.1.0`) are **forbidden** in Staging and Production deployments. Before deploying or upgrading, inspect every image manifest list (`linux/amd64` + `linux/arm64`) with **`docker buildx imagetools inspect`** and pin its immutable top-level `@sha256:` digest:

```bash
# 1. Inspect immutable multi-arch manifest-list digests (matches Dockerfile/Compose pinned versions)
docker buildx imagetools inspect rust:1.100.1-alpine
docker buildx imagetools inspect caddy:2.9.1-alpine
docker buildx imagetools inspect <REGISTRY>/pca-relay-server:<RELEASE_TAG>
docker buildx imagetools inspect <REGISTRY>/pca-pdf-sanitizer-worker:<RELEASE_TAG>

# Optional BYOR / PostgreSQL + Observability / Backup utility images (pin ONLY images enabled in your deployment):
docker buildx imagetools inspect binwiederhier/ntfy:v2.11.0
docker buildx imagetools inspect clamav/clamav:1.5.5-debian13-slim
docker buildx imagetools inspect keinos/sqlite3:3.49.1
docker buildx imagetools inspect postgres:16.8-alpine
docker buildx imagetools inspect otel/opentelemetry-collector-contrib:0.120.0
docker buildx imagetools inspect victoriametrics/victoria-logs:v1.18.0-victorialogs
docker buildx imagetools inspect prom/prometheus:v3.2.1

# 2. When building release images, pass the resolved builder digest via --build-arg:
docker build -f infra/relay/Dockerfile \
  --build-arg "RUST_IMAGE=rust:1.100.1-alpine@sha256:<RESOLVED_MANIFEST_DIGEST>" \
  -t <REGISTRY>/pca-relay-server:<RELEASE_TAG> .

# 3. Record both NEW and PREV top-level "Digest: sha256:..." pins
#    in /etc/pca/.env.byor AND /etc/pca/.env.rollback (enabling < 60s rollback per R3.6).
```

Verify the pulled images match the pinned digests locally before swap (never shell-source `.env.byor`):
```bash
docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml pull
docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml config --images
docker image inspect "<REGISTRY>/pca-relay-server@sha256:<PINNED_64_HEX_DIGEST>" --format '{{.RepoDigests}}'
```

### 2.5 ACME TLS `>= 1.2 / 1.3` Bring-Up & Live Security Verification

1. Start the BYOR stack:
   ```bash
   docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml up -d
   docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml ps
   ```
2. Verify ACME TLS `>= 1.2 / 1.3` certificate issuance, protocol floor, and HSTS on **both** `relay.<domain>` and `media.<domain>`:
   ```bash
   # Assert TLS 1.3 succeeds and inspect certificate issuer & expiry (> 21 days TTL required)
   for host in "relay.<domain>" "media.<domain>"; do
     echo "=== TLS 1.3 & Cert Check: ${host} ==="
     openssl s_client -connect "${host}:443" -servername "${host}" -tls1_3 </dev/null 2>/dev/null \
       | openssl x509 -noout -subject -issuer -dates
   done

   # Assert deprecated TLS 1.1 is REJECTED fail-closed (must fail handshake!)
   if openssl s_client -connect "relay.<domain>:443" -servername "relay.<domain>" -tls1_1 </dev/null 2>/dev/null \
       | grep -q "Cipher is"; then
     echo "FATAL: TLS 1.1 unexpectedly accepted!" && exit 1
   else
     echo "PASS: TLS 1.1 rejected fail-closed"
   fi

   # Verify HSTS, HTTP CSP (frame-ancestors 'none'), Referrer-Policy (no-referrer), nosniff & external 404 blocks:
   curl -sI "https://relay.<domain>/app/" | grep -iE 'strict-transport-security|content-security-policy|referrer-policy|x-content-type-options|permissions-policy'
   for path in /metrics /readyz /healthz /health/ready /health/live /blossom/upload; do
     test "$(curl -s -o /dev/null -w '%{http_code}' "https://relay.<domain>${path}")" = "404"
   done
   ```

### 2.6 Optional BYOR Compose Profiles (`--profile push`, `--profile scan-4gb`) & LNURL Override

| Profile / Override | Command Flag | Extra RAM Footprint | Minimum Node RAM | Operational Scope & Safety Rule |
|---|---|---|---|---|
| **Self-Hosted Blind Push (`ntfy`)** | `--profile push` | **`~20 MB` RAM** (`binwiederhier/ntfy:v2.11.0@sha256:<PINNED>`, `64m` cap) | **`>= 1 GB` RAM** (safe on `$5/mo` BYOR!) | Provides sovereign UnifiedPush wakeups for de-Googled Android `foss` APKs (`INT-02`: 3-field zero-content wakeup, `30d` sliding token TTL, `60s` burst coalescing, Tier-1 outbound SSRF guard). Runs hardened non-root on unprivileged port **`2586`** (`NTFY_WEB_ROOT=disable`, `NTFY_LOG_LEVEL=fatal` for `0` IP/access logs, `NTFY_ENABLE_SIGNUP=false`, `NTFY_ATTACHMENT_TOTAL_SIZE_LIMIT=0`). Requires `push.<domain>` DNS, `PCA_NTFY_HOST`, and uncommenting Section 3 (`reverse_proxy ntfy:2586`) in [`infra/caddy/Caddyfile`](../../infra/caddy/Caddyfile). |
| **Self-Hosted Malware Scanner (`clamav`)** | `--profile scan-4gb` *(PostgreSQL + Observability: `--profile scan`)* | **`~1.0–1.4 GB` RAM** (`clamav/clamav:1.5.5-debian13-slim@sha256:<PINNED>`, `1536m` cap) | **STRICTLY `>= 4 GB` RAM ONLY** *(e.g. Hetzner `CAX11`/`CX22`)* | Uses bundled ClamAV signature database (`CLAMAV_NO_FRESHCLAMD=true`) on the isolated `internal: true` `scan_net` network joined by `relay-server` (`0` direct internet egress from `clamav`; update signatures via pinned image updates or out-of-band signature volume refresh). **DO NOT enable on `1–2 GB` BYOR nodes** — `clamd` will trigger Linux OOM-killer and crash `relay-server`! On `1–2 GB` nodes, rely on mandatory Layer 1 Pre-Commit EXIF/MIME/re-encode + `SHA-256` deny-list + jailed `--network=none` PDF worker + `< 15 min` Steward `BUD-09` takedown. |
| **Community LNURL / `NIP-57` Zaps (Mode A / B / C)** | `-f infra/compose/docker-compose.lnurl.override.yml` | **`0 MB` extra** *(enables `PCA_LNURL_*` env pass-through into `relay-server`)* | **`>= 1 GB` RAM** | Base BYOR and PostgreSQL + Observability Compose files intentionally omit `PCA_LNURL_*` so communities not using LNURL never trip partial-config fail-closed validation. Set all required `PCA_LNURL_*` vars in `.env` and layer `infra/compose/docker-compose.lnurl.override.yml` on top of the base Compose file. |

Launch with optional profiles and/or LNURL override:
```bash
# Example: 1-2 GB BYOR node with sovereign UnifiedPush only
docker compose --env-file /etc/pca/.env.byor --profile push \
  -f infra/compose/docker-compose.byor.yml up -d

# Example: >= 4 GB BYOR node (Hetzner CAX11/CX22) with UnifiedPush + local ClamAV
docker compose --env-file /etc/pca/.env.byor --profile push --profile scan-4gb \
  -f infra/compose/docker-compose.byor.yml up -d

# Example: BYOR node enabling Mode A / B / C Community LNURL / NIP-57 Zaps
docker compose --env-file /etc/pca/.env.byor \
  -f infra/compose/docker-compose.byor.yml \
  -f infra/compose/docker-compose.lnurl.override.yml up -d
```

### 2.7 Start9 (EmbassyOS) & Umbrel Sovereign Appliance Packaging Notes

Both Start9 and Umbrel run the exact same multi-arch (`linux/amd64` + `linux/arm64`) static MUSL OCI images (`pca-relay-server` `25–60 MB` RSS with graceful `SIGTERM` WAL shutdown + `pca-pdf-sanitizer-worker` `0 MB` idle):
1. **Start9 (`.s9pk` Manifest Blueprint):**
   - **Data Volume:** Mount persistent Start9 data volume to `/var/lib/pca` (SQLite WAL `relay.db` storing both Nostr events and embedded `blossom_blobs` payloads).
   - **Health Check:** Wire Start9 `health-checks.ready` directly to `/relay-server --healthcheck` (`/readyz`, exit `0`).
   - **Config Spec:** Lock the 7 fail-closed invariants (`REQUIRE_RELAY_MEMBERSHIP=true`, `NIP42_ENFORCE_READ=true`, `NIP42_ENFORCE_WRITE=true`, `REJECT_LEGACY_NIP04=true`, `PCA_RATE_LIMITER_ENABLED=true`) to non-disableable `true`; expose `OWNER_PUBKEY`, `PCA_COMMUNITY_SLUG`, `PCA_CANONICAL_WSS_URL`, and `PCA_BLOSSOM_URL` as required validated fields.
   - **Clearnet TLS & Isolated Origin Note:** Mobile clients (Android/iOS) and Mode A/B/C LNURL require valid public clearnet FQDNs (`wss://relay.<domain>` + distinct `https://media.<domain>` — `.onion` domains are rejected by `is_valid_public_fqdn` in [`startup_preflight.rs`](../../services/relay-server/src/startup_preflight.rs)). Pair Start9 with a lightweight WireGuard/Caddy clearnet ingress tunnel for external mobile reachability while keeping all custody & storage on the home appliance.
   - **Backup Hook:** Invoke `sqlite3 -readonly -cmd ".timeout 10000" /var/lib/pca/relay.db ".backup '/var/lib/pca/backup-staging.db'"` inside the Start9 pre-backup container hook against the mounted `/var/lib/pca` volume before EmbassyOS encrypts the volume snapshot (never raw-copy a live WAL DB!).
2. **Umbrel (`umbrel-app.yml` + `docker-compose.yml` Blueprint):**
   - Map `${APP_DATA_DIR}/data:/var/lib/pca` with `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and `mem_limit: 512m`.
   - Declare `pdf-sanitizer-worker` as a strictly `network_mode: none` container with `infra/seccomp/pdf-worker.json` and `mem_limit: 256m`.
   - Terminate clearnet HTTPS/WSS for `relay.<domain>` and isolated `media.<domain>` via Caddy (never expose raw port `8080` or `/metrics` on the Umbrel host bridge).

---

## Track 3 — Encrypted Off-Host Backup, Tombstone Ledger Replay & 1-Click Sovereign Exit Migration

### 3.1 RPO / RTO Targets, Split-KEK Encryption & Tombstone Separation

Per [`PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](PHASE_2_INTEGRATION_OPS_AND_SLAS.md) §2.4:
- **RPO (Recovery Point Objective):** **`<= 15 minutes`** (Self-Hosted PostgreSQL continuous WAL / `15-min` incrementals; BYOR recommended `<= 15–60 min`).
- **RTO (Recovery Time Objective):** **`<= 4 hours`** (`< 60 min` single-tenant target; `<= 4h` clean host rebuild).
- **Retention Schedule:** `15-min` incrementals `48 hours` | daily snapshots `30 days` | weekly snapshots `90 days`.
- **Split-KEK Rule:** Backup encryption KEK (`RESTIC_PASSWORD` / `pgBackRest` cipher key) resides in an isolated key boundary strictly outside DB/Blossom volumes. **Zero unencrypted snapshots leave the host.**
- **Separate Immutable Purge Tombstone Stream (`NEG-11`):** Export `backup_tombstone_ledger` and `blossom_denylist` to an **independent append-only off-host stream** on every purge and every backup cycle so restoring an older historical snapshot ALWAYS replays the latest tombstones before serving traffic!

### 3.2 BYOR SQLite WAL Encrypted Backup (`sqlite3 .backup` on Docker Named Volume `relay_data` + `restic`)

> [!WARNING]
> **NEVER raw-`cp` a live SQLite WAL file (`relay.db`) AND NEVER run host `sqlite3 /var/lib/pca/relay.db`!**
> - Copying a live WAL database while `relay-server` is writing can capture inconsistent `-wal`/`-shm` frames and corrupt the backup. Always use SQLite's online `.backup` API.
> - In Docker Compose ([`docker-compose.byor.yml`](../../infra/compose/docker-compose.byor.yml)), `/var/lib/pca` is a **Docker named volume (`relay_data`)** mounted inside `relay-server`, NOT a host directory. Running `sqlite3 /var/lib/pca/relay.db` on the host creates an empty false-pass database!
> - **Slice 5.1 Embedded Blossom Storage Note:** All Blossom media payloads live **atomically inside `relay.db`'s `blossom_blobs` table** (there is no `/var/lib/pca/blossom` directory). Taking a single online `.backup` snapshot of `relay.db` captures Nostr events, governance tables, Tombstone Ledger, and Blossom blobs in one consistent point-in-time artifact!

```bash
#!/usr/bin/env sh
# /usr/local/sbin/pca-byor-backup.sh (run via systemd timer every 15 min)
set -eu

ENV_FILE="${1:-/etc/pca/.env.byor}"
COMPOSE_FILE="${2:-infra/compose/docker-compose.byor.yml}"
SQLITE_IMAGE="${PCA_SQLITE_IMAGE:-keinos/sqlite3:3.49.1}"  # Pin @sha256: in Staging/Prod (§2.4)

export RESTIC_REPOSITORY="s3:https://<offhost-s3-endpoint>/<bucket-name>"
export RESTIC_PASSWORD_FILE="/etc/pca/restic.key"        # chmod 600, contains <REDACTED_SECRET>
export AWS_SHARED_CREDENTIALS_FILE="/etc/pca/s3.creds"   # chmod 600, <REDACTED_SECRET>

# 0. Resolve the exact Docker named volume `relay_data` bound to `/var/lib/pca` on `relay-server`
RELAY_CID="$(docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" ps -q relay-server)"
test -n "${RELAY_CID}"
RELAY_VOL="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/pca"}}{{.Name}}{{end}}{{end}}' "${RELAY_CID}")"
test -n "${RELAY_VOL}"

mkdir -p /var/backups/pca
STAGE_DIR="$(mktemp -d /var/backups/pca/snap.XXXXXX)"
chown 65534:65534 "${STAGE_DIR}"
trap 'rm -rf "${STAGE_DIR}"' EXIT

# 1. Atomic online SQLite WAL snapshot from Docker named volume `relay_data` (safe under live writes!)
#    `-readonly` forbids SQL writes & fails closed if `relay.db` is missing; `--user 65534:65534` matches
#    `relay-server`'s UID/GID so WAL `-shm` read-mark coordination never leaves root-owned files.
docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges:true --user 65534:65534 \
  -v "${RELAY_VOL}:/var/lib/pca" \
  -v "${STAGE_DIR}:/stage" \
  "${SQLITE_IMAGE}" -readonly -cmd ".timeout 10000" /var/lib/pca/relay.db \
  ".backup '/stage/relay.db'"

# 2. Verify staged snapshot SQLite structural integrity before encrypting (mounted strictly `:ro`)
CHECK_OUT="$(docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges:true --user 65534:65534 \
  -v "${STAGE_DIR}:/stage:ro" \
  "${SQLITE_IMAGE}" -readonly /stage/relay.db "PRAGMA quick_check;")"
test "${CHECK_OUT}" = "ok"

# 3. Export separate append-only Tombstone Ledger & Deny-List snapshot (0 content bytes)
docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges:true --user 65534:65534 \
  -v "${STAGE_DIR}:/stage:ro" \
  "${SQLITE_IMAGE}" -readonly -json /stage/relay.db \
  "SELECT artifact_type, artifact_id, purged_at_unix, reason_code FROM backup_tombstone_ledger ORDER BY artifact_type ASC, artifact_id ASC;" \
  > "${STAGE_DIR}/tombstone_ledger.json"
docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges:true --user 65534:65534 \
  -v "${STAGE_DIR}:/stage:ro" \
  "${SQLITE_IMAGE}" -readonly -json /stage/relay.db \
  "SELECT sha256, reason_code, added_at_unix FROM blossom_denylist ORDER BY sha256 ASC;" \
  > "${STAGE_DIR}/blossom_denylist.json"

# 4. AEAD-encrypt and push off-host via restic
#    (In Slice 5.1, Blossom blobs live atomically inside `relay.db`'s `blossom_blobs` table — no `/var/lib/pca/blossom`!)
restic backup --tag byor-15m \
  "${STAGE_DIR}/relay.db" \
  "${STAGE_DIR}/tombstone_ledger.json" \
  "${STAGE_DIR}/blossom_denylist.json"

# 5. Enforce retention (48h incrementals, 30d daily, 90d weekly)
restic forget --keep-hourly 48 --keep-daily 30 --keep-weekly 13 --prune

# 6. Record UTC completion timestamp for Probe #7 (Backup Freshness <= 30 min)
date -u +%s > /var/backups/pca/last_backup_success_unix
```

### 3.3 Self-Hosted PostgreSQL 16+ WAL Encrypted Backup (`pgBackRest` — `ADR-0008`)

Self-Hosted PostgreSQL + Observability deployments (`docker-compose.postgres-observability.yml`) achieve **`RPO <= 15 min`** via continuous PostgreSQL 16+ WAL archiving + AEAD-encrypted `pgBackRest` (with isolated off-host cipher key `<REDACTED_SECRET>`). PostgreSQL stores Blossom media payloads atomically inside PostgreSQL `blossom_blobs.payload` (`BYTEA`), so `pgBackRest` WAL snapshots capture events, governance state, Tombstone Ledger, and Blossom blobs atomically in one consistent point-in-time recovery set (hourly off-region Garage/S3 replication applies to optional external object-store topologies):

```ini
# /etc/pgbackrest/pgbackrest.conf (excerpt — zero real keys!)
[global]
repo1-type=s3
repo1-s3-endpoint=<offhost-s3-endpoint>
repo1-s3-bucket=<pca-postgres-backups>
repo1-s3-key=<REDACTED_SECRET>
repo1-s3-key-secret=<REDACTED_SECRET>
repo1-cipher-type=aes-256-cbc
repo1-cipher-pass=<REDACTED_SECRET>
repo1-retention-full=13
repo1-retention-diff=30
process-max=2
start-fast=y

[pca-postgres]
pg1-path=/var/lib/postgresql/data
```

In `postgresql.conf`, set `archive_mode = on`, `archive_command = 'pgbackrest --stanza=pca-postgres archive-push %p'`, and **`archive_timeout = 900`** (`<= 15 min` RPO even on low-traffic communities). Scheduled backup commands:
```bash
# Daily differential / weekly full (WAL streams continuously every <= 15 min)
pgbackrest --stanza=pca-postgres --type=diff backup
pgbackrest --stanza=pca-postgres --type=full backup
pgbackrest --stanza=pca-postgres info --output=json
```

### 3.4 Mandatory Tombstone Ledger Non-Resurrection Restore Drill (`NEG-11`)

> [!CAUTION]
> **Blocking Non-Resurrection Invariant (`PHASE_2_INTEGRATION_OPS_AND_SLAS.md` §2.4, [`tombstone_ledger.rs`](../../services/relay-server/src/tombstone_ledger.rs)):**
> Restoring a historical snapshot **MUST NEVER** resurrect `BUD-09` / `INT-06` purged CSAM/abusive media or deleted `NIP-09` / Steward-purged events. External Caddy traffic MUST remain **STOPPED / ISOLATED** until Step 4 asserts **`0` resurrected rows/blobs**!

Execute monthly (and on every disaster recovery or Slice 5.2/5.4 staging drill) inside an **isolated recovery container**:

1. **Restore Historical Snapshot (Traffic Isolated):**
   - *BYOR SQLite:* `restic restore <HISTORICAL_SNAPSHOT_ID> --target /var/restore/pca`
   - *Self-Hosted Postgres:* `pgbackrest --stanza=pca-postgres --type=time --target="YYYY-MM-DD HH:MM:SS+00" restore`
2. **Fetch Latest Append-Only Tombstone Ledger & Deny-List Stream:**
   - Pull the **most recent** `tombstone_ledger.json` and `blossom_denylist.json` from the independent off-host append-only backup stream (newer than the historical DB snapshot!).
3. **Replay Tombstones & Purge Resurrected Artifacts BEFORE Booting Public Traffic:**
   ```sql
   -- Step A: Union latest off-host tombstones & denylist into restored DB
   -- (ANSI SQL on both SQLite 3.46+ & PostgreSQL 16+: INSERT ... ON CONFLICT DO NOTHING)
   -- After loading latest tombstones into backup_tombstone_ledger and hashes into blossom_denylist:

   -- Step B: Purge any resurrected Nostr events & linked zap_receipt_payments
   DELETE FROM zap_receipt_payments
    WHERE lower(receipt_event_id) IN (
      SELECT lower(artifact_id) FROM backup_tombstone_ledger WHERE artifact_type = 'event'
    );
   DELETE FROM nostr_events
    WHERE lower(id) IN (
      SELECT lower(artifact_id) FROM backup_tombstone_ledger WHERE artifact_type = 'event'
    );

   -- Step C: Purge any resurrected Blossom blobs (and delete matching files on disk/object store!)
   DELETE FROM blossom_blobs
    WHERE lower(sha256) IN (
      SELECT lower(artifact_id) FROM backup_tombstone_ledger WHERE artifact_type = 'blob'
    )
       OR lower(sha256) IN (SELECT lower(sha256) FROM blossom_denylist);
   ```
   In Slice 5.1/5.2, Blossom media payloads live atomically inside `blossom_blobs.payload` (`relay.db` on BYOR SQLite WAL, `BYTEA` on Self-Hosted PostgreSQL 16+), so Step C purges both metadata and blob bytes atomically (no separate `/var/lib/pca/blossom` directory exists). For optional external object-store topologies (Garage/S3), also delete any Garage/S3 objects matching any `artifact_type='blob'` tombstone or `blossom_denylist` hash!
4. **Blocking Post-Replay Verification Assertions (ALL Must Return `0`):**
   ```sql
   -- 1. Zero resurrected events (MUST == 0)
   SELECT COUNT(*) FROM nostr_events
    WHERE lower(id) IN (SELECT lower(artifact_id) FROM backup_tombstone_ledger WHERE artifact_type = 'event');

   -- 2. Zero resurrected or denylisted blobs (MUST == 0)
   SELECT COUNT(*) FROM blossom_blobs
    WHERE lower(sha256) IN (SELECT lower(artifact_id) FROM backup_tombstone_ledger WHERE artifact_type = 'blob')
       OR lower(sha256) IN (SELECT lower(sha256) FROM blossom_denylist);

   -- 3. Class B-2 zero-correlation invariant intact (MUST == 0)
   SELECT COUNT(*) FROM blossom_blobs
    WHERE storage_class = 'B-2' AND uploader_pubkey IS NOT NULL;

   -- 4. Ephemeral NIP-42/NIP-98 zero-storage invariant intact (MUST == 0)
   SELECT COUNT(*) FROM nostr_events WHERE kind IN (22242, 27235);
   ```
5. **Final Pre-Traffic Security Gate:** Start `relay-server` behind loopback only, verify `GET /readyz == 200`, verify `moderation_audit_log` SHA-256 hash-chain continuity, and execute **`NEG-02` unauthenticated `REQ` probe** (`0` leaked events) before opening Caddy external traffic.

### 3.5 Cross-Host / Cross-Engine 1-Click Sovereign Exit Export & Zero-Downtime Migration (`ADR-0008`)

Every community retains full hardware-/VPS-migration, disaster recovery, and data portability without vendor lock-in per [`PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](PHASE_2_INTEGRATION_OPS_AND_SLAS.md) §2.5 and [`sovereign_export.rs`](../../services/relay-server/src/sovereign_export.rs).

#### Canonical Export Bundle Contents & Fail-Closed Import Verification
Triggered by the Community `owner` via `NIP-98` authenticated request (`<= 4` exports/`24h`, max `1 / 6h`; signed download URL `15 min` TTL, refreshable within `24h`, HTTP `Range` resumable):
- **`manifest.json` + `manifest.sig`** (Nostr `kind:30078`, `d`-tag `sovereign-export:<community_slug>`, `content: "sovereign-exit-manifest-v1"`, single `manifest_sha256` tag signed by `owner_pubkey` / Relay key; verified via BIP-340 Schnorr in [`sovereign_export.rs:659-683`](../../services/relay-server/src/sovereign_export.rs#L659-L683)).
- **`events.jsonl`** (deterministic `(created_at ASC, id ASC)` order; excludes `kind:22242`/`27235`, tombstoned IDs, and expired `NIP-40` events; `100%` BIP-340 Schnorr signatures, `NIP-04`/`NIP-70` scope, Zero-GPS, and `kind:9735` channel-scope/relay bindings verified on import).
- **`blossom/<sha256>` + `blossom_index.json`** (`SHA-256` + `size_bytes` + MIME allowlist verified byte-for-byte; **`uploader_pubkey: null` strictly enforced on all Class B-2 blobs**).
- **`denylist_sha256.json` + `tombstones`** (unioned with target DB tombstones/denylist; any pre-existing target rows matching imported tombstones are purged with `0` resurrections).
- **`governance_state.json`** (`community_members` roster/roles/A1 merchant delegations, `community_handles`, `released_handle_cooldowns`, `zap_receipt_payments`) and **`audit_log_chain.jsonl`** (`100%` SHA-256 hash-chain continuity verified via `verify_audit_chain`).
- **Explicitly Excluded:** `kind:22242`/`27235` auth events, raw `NIP-43` invite codes, purged/tombstoned blobs (`0 bytes`), `NIP-56` reporter pubkeys, volatile anti-DoS IP tables, host TLS/DB/scanner keys, and member `nsec`/wallet seeds.

#### 6-Step Zero-Downtime Hardware / VPS Migration Cutover Sequence
1. **Pre-Stage Target Node (`T-24h` to `T-1h`):** Provision Target BYOR or PostgreSQL + Observability VPS (Track 2) with identical `OWNER_PUBKEY`, `PCA_COMMUNITY_SLUG`, `REQUIRE_RELAY_MEMBERSHIP=true`, and verified ACME TLS (`relay.<domain>` + `media.<domain>`). If migrating a custom domain, lower DNS TTL to `60s` at `T-24h`. Import full baseline Export Bundle onto Target.
2. **Blocking Cryptographic & Security Check on Target:**
   - Assert `manifest.sig` + `manifest_sha256` valid, `100%` event Schnorr sigs pass, `audit_log_chain.jsonl` continuous, `100%` `blossom/<sha256>` hashes valid with `uploader_pubkey == null` on Class B-2, `0` tombstoned/denylisted artifacts resurrected.
   - Run synthetic **`NEG-02`** unauthenticated `REQ` probe (`["CLOSED", ..., "auth-required: RELAY_AUTH_CHALLENGE_FAILED"]`, `0` leaked events), non-member `NIP-42` `AUTH` probe (`["OK", "<id>", false, "restricted: RELAY_MEMBERSHIP_DENIED"]` + immediate socket close), and Class B-1 unauthenticated `GET /blossom/<sha256>` probe (HTTP `401` `{"error":"RELAY_AUTH_CHALLENGE_FAILED"}`, `0` media payload bytes) against Target.
3. **Read-Only Delta Freeze (`T-0`, `< 10 min` write freeze):** Community `owner` switches Source Relay to `MIGRATION_READ_ONLY` (members read feeds & offline Classroom seamlessly; writes return typed `RELAY_MIGRATING` preserving local drafts). Export delta since `T-1h`, import delta to Target, and verify exact event/blob/audit count parity.
4. **Pointer Cutover:**
   - *Same Custom Domain:* Switch DNS `A`/`AAAA` to Target VPS; confirm TLS `wss://` handshake and authenticated `NIP-42` `OK`/`EOSE` canary pass.
   - *New Domain / URL (e.g., `wss://relay.old-host.org` -> `wss://relay.town.org`):* Source Relay serves an `owner_pubkey`-signed **Migration Pointer** (`NIP-11` `migration_target` + `#announcements` signed notice + signed Directory Card update) for **`30 days`**. Clients verify `owner_pubkey` signature before automatically repointing `CommunityRelayPool` (all member `npub`s, `NIP-43` roles, Classroom progress, and non-custodial Bitcoin wallets remain `100%` intact).
5. **72-Hour Warm Standby Rollback Window (`R3.6`):** Keep Source Relay intact in read-only standby for `72 hours`. If Target breaches SLOs, revert DNS/redirect and unfreeze Source in `< 60 s` with zero data loss.
6. **Verified Source Decommission (`T+30d`):** After 30-day client cutover and explicit Community `owner` sign-off, cryptographically wipe the decommissioned source host's DB volume and Blossom storage.

---

## Track 4 — Mandatory Local Release Pre-Flight Checklist (Closes `OPS-P4S6-04` #4)

Before tagging any release, building any Staging/Production OCI image, or requesting independent gate sign-off, the release operator MUST run **BOTH** `just verify-r3-gate` **AND** `just verify-web-build-sri`, plus the dedicated CSP unit-test suite, on a clean Git working tree (`git status --short` empty). **Any non-zero exit code or single test flake blocks image build and promotion unconditionally.**

### 4.1 Exact Blocking Pre-Flight Command Sequence

```powershell
# Run from repository root (Windows PowerShell 5.1; Linux/macOS: replace `; if ($LASTEXITCODE...)` with `set -e`)

# 1. Confirm clean Git baseline (zero uncommitted drift)
git status --short

# 2. Full 3x Zero-Flake Offline R3 Gate (governance, hooks, lint-rust, zero-lopdf,
#    17-prod/0-test FFI export table, lint-flutter, 3x Rust offline, 3x Flutter FFI parity)
just verify-r3-gate
if ($LASTEXITCODE -ne 0) { throw "BLOCKED: just verify-r3-gate failed" }

# 3. Offline Web Companion Build + SHA-384 SRI Stamping + Strict CSP & CDN Sovereignty Gate
#    (Closes OPS-P4S6-04 #4 alongside verify-r3-gate!)
just verify-web-build-sri
if ($LASTEXITCODE -ne 0) { throw "BLOCKED: just verify-web-build-sri failed" }

# 4. Dedicated Strict CSP Optional-Directive Unit Tests (Closes SEC-P4S6-CODE-04)
node --test scripts/verify_web_sri_and_csp.test.mjs
if ($LASTEXITCODE -ne 0) { throw "BLOCKED: verify_web_sri_and_csp.test.mjs failed" }

# 5. Validate Edge Caddyfiles & Prometheus Alert Rules (0 syntax errors)
docker run --rm -v "${PWD}\infra\caddy:/etc/caddy:ro" caddy:2.9.1-alpine caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
if ($LASTEXITCODE -ne 0) { throw "BLOCKED: Caddyfile validation failed" }
docker run --rm -v "${PWD}\infra\caddy:/etc/caddy:ro" caddy:2.9.1-alpine caddy validate --config /etc/caddy/Caddyfile.local --adapter caddyfile
if ($LASTEXITCODE -ne 0) { throw "BLOCKED: Caddyfile.local validation failed" }
docker run --rm --entrypoint promtool -v "${PWD}\infra\compose\alerts:/alerts:ro" prom/prometheus:v3.2.1 check rules /alerts/slo_rules.yml
if ($LASTEXITCODE -ne 0) { throw "BLOCKED: slo_rules.yml validation failed" }
```

*(Linux/macOS `sh`: run under `set -eu` and swap `${PWD}\...` for `$(pwd)/...`.)*

### 4.2 Phase-Gated Additional Pre-Flight Checks (Slices 5.2–5.4)
- **Slice 5.2 Active (Dual-Storage Parity — Closes `OPS-P4S6-04` #3):** `just test-storage-parity` (`Exit 0` across file-backed SQLite WAL + ephemeral loopback `postgres:16.8-alpine` with `PCA_REQUIRE_LIVE_POSTGRES=1`: `NEG-01`–`NEG-18`, drill-only `.down.sql` up/`N-1`/down/up rollback check, `0` `.down.sql` references in `services/relay-server/src/**`, Tombstone `0`-resurrection, and Self-Hosted PostgreSQL 16+ -> BYOR SQLite Sovereign Exit Export round-trip; compose alongside Stage 6 jailed PDF/EICAR `NEG-04B` & `>= 500` WS `1 vCPU/1 GB` BYOR bench).
- **Slice 5.3 Active (Opt-In Live TLS & Bitcoin-Only Spark — PR 5.3a + PR 5.3b):** `just check-live-tls-offline` (`0` banned crates, default-feature isolation, loopback TLS 1.3 tests), `just check-spark-bitcoin-only` (in parallel CI Job 2b or isolated Linux Docker with `protobuf-compiler` + `libprotobuf-dev`: `SEC-P3-05` 4-gate check, `Network::Regtest` lock, `live-spark-mainnet` OFF, `0` `boltz`/`uniffi`/`openssl-sys`/`aws-lc-rs`, Clippy & unit tests), `cargo deny check advisories licenses bans sources --all-features --locked`, and `0` committed `PCA_BREEZ_API_KEY` literals (`CR-P3-07`).
- **Slice 5.4 (Live Remote CI & Reproducible APK):** Live remote `.github/workflows/ci.yml` green across Jobs 1–3, clean-room `--network=none` dual-container `SHA-256(A) == SHA-256(B)` FOSS APK diff, and offline hardware release signing ceremony.

### 4.3 Release Pre-Flight & Production Gate Sign-Off Table (`author != verifier`)

| Mandatory Gate (`DEPLOYMENT_AND_ROLLBACK_BASELINE.md` §4) | Command / Evidence Reference | Required Verifier | Status |
|---|---|---|---|
| `just verify-r3-gate` (`Exit 0`, `3/3` zero-flake offline, `0` `protoc`) | Local / CI Job 1–3 transcript | `qa-strategist` | `[ ] PASS` |
| `just test-storage-parity` (`Exit 0`, SQLite WAL + live PostgreSQL 16+) | Stage 6 dual-storage parity, `.down.sql` drill & Postgres -> SQLite Sovereign Exit (`OPS-P4S6-04` #3) | `qa-strategist`, `architect`, `deploy-ops` | `[ ] PASS` |
| `just check-live-tls-offline` + `just check-spark-bitcoin-only` (`Exit 0`) | Opt-in PR 5.3a TLS 1.3 & PR 5.3b `SEC-P3-05` Bitcoin-only / `Network::Regtest` / `CR-P3-07` gate | `qa-strategist`, `security-auditor`, `code-reviewer` | `[ ] PASS` |
| `just verify-web-build-sri` + `node --test scripts/verify_web_sri_and_csp.test.mjs` (`Exit 0`) | SRI hash & CSP audit output (`OPS-P4S6-04` #4) | `qa-strategist`, `security-auditor` | `[ ] PASS` |
| Caddyfile (`Caddyfile`, `Caddyfile.local`) + Self-Hosted PG TLS/`pg_hba.conf` + `slo_rules.yml` + `@sha256:` image digests | Validation, TLS `>= 1.2` & `imagetools inspect` output | `deploy-ops`, `security-auditor` | `[ ] PASS` |
| Independent Code Review Gate | Diff & ADR compliance audit | `code-reviewer` | `[ ] PASS` |
| Independent Security Audit Gate | SAST, secrets, CSP, R3.3 redaction, `NEG-02` | `security-auditor` | `[ ] PASS` |
| Staging Soak (`24h`–`72h`) & Timed `< 60 s` Rollback Drill | [`CANARY_SLO_AND_ROLLBACK_RUNBOOK.md`](CANARY_SLO_AND_ROLLBACK_RUNBOOK.md) §5.4 | `deploy-ops`, `qa-strategist` | `[ ] PASS` |
| **Human Operator Production Go-Live Sign-Off** | Explicit approval recorded (`GC5-10`) | **Human Operator** | `[ ] APPROVED` |
