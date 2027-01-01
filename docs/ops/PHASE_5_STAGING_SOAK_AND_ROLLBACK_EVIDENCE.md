# Phase 5 Staging Soak, Stage 6 Live Container Benchmarks & `< 60 s` Rollback Evidence (`Project_Communty_App`)

- **Document Status:** `Phase 5 Slices 5.4a–5.4d Signed Off + Milestone 1B Live Remote BYOR Staging Evidence Recorded (9d33a2d, 2026-12-17) — Live Public ACME TLS 1.3 (GC5-03), Timed Remote 6.054 s Rollback (GC5-08), Off-Host SQLite WAL Backup/Restore & Live Soak T0 Start Active (24–72 h Accruing); Milestone 1B Independent Verifier Gate, 24–72 h Soak Completion, Milestone 2 Live Regtest Spark E2E / Client APK Refresh, Permanent Kijiji Domain, Q5 RC Hardware Signing & Human Go-Live Pending`
- **Owner Role:** `deploy-ops` *(Exclusive Write Path: `docs/ops/**`; `author != verifier` enforced — independent verifier sign-off required before gate closure)*
- **Date (UTC):** `2026-12-15` *(Local Docker & Stage 6)* · `2026-12-17` *(Milestone 1B Remote BYOR Node Evidence)*
- **Verified Code Baseline:** Commit `c06464c` + Slice 5.4a/5.4b live verification fixes (Human Operator HITL A1); Milestone 1B live remote BYOR node built from commit **`9d33a2d`** (`2026-12-17`)
- **Execution Environment:** Local Docker Desktop Engine `28.3.0` + Rust Stage 6 test harness (§1–§6); Remote BYOR Linux host `bb-kimbo-relay-01` (`Ubuntu 24.04 LTS` + portable Docker Compose, §7 — **zero real member PII, zero real keys, zero Mainnet sats**)
- **Accepted ADRs Honored (`0` deviations):** `ADR-0001`, [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md), [`ADR-0006`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) *(`Accepted`, `9d33a2d`)*
- **Governing Baselines & Runbooks:**
  - [`docs/ops/PHASE_5_EXECUTION_PLAN.md`](PHASE_5_EXECUTION_PLAN.md) *(§3.3 #5 Stage 6 Benchmarks, §5.2 Staging Soak & `< 60 s` Rollback Drill `L200`, §5.4 Go-Live Gates `GC5-01`–`GC5-10`)*
  - [`docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md`](STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md)
  - [`docs/ops/CANARY_SLO_AND_ROLLBACK_RUNBOOK.md`](CANARY_SLO_AND_ROLLBACK_RUNBOOK.md) *(§5.4 Rollback Evidence Template)*
  - [`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](DEPLOYMENT_AND_ROLLBACK_BASELINE.md) *(Pillars `R3.5`, `R3.6`)*

---

## 1. Production `FROM scratch` Static Alpine MUSL OCI Builds

Built cleanly from committed [`infra/pdf-sandbox/Dockerfile`](../../infra/pdf-sandbox/Dockerfile) and [`infra/relay/Dockerfile`](../../infra/relay/Dockerfile) pinned to the exact immutable multi-arch Rust builder digest **`rust:1.100.1-alpine@sha256:2f8c15e04967a212aa08ed42123f793030e0db65b3d5da840b54cc48ef4bd51b`**:

| Image Tag | Observed Image ID (`sha256:`) | Final Image Size | Runtime User | Build Context / Duration | Health Probe & Hygiene Result |
|---|---|---|---|---|---|
| **`pca-pdf-sanitizer-worker:slice54`** | `sha256:cf2e67ff985718afb2cfe673c4b9e9729795e9ad738ad84182b44f8c43eaed47` | **`648,186 B` (`0.65 MB`)** | `65534:65534` (`FROM scratch`) | `2.51 MB` context / `1m07s` | Static MUSL binary, `0` shell, `0` network tools |
| **`pca-relay-server:slice54`** | `sha256:16069ca7da70004e316add7b21adf1958d91f1cd6045de349e202911b4676fa9` | **`5,400,349 B` (`5.40 MB`)** | `65534:65534` (`FROM scratch`) | `2m47s` | Native `/relay-server --healthcheck` exited **`0`** (`0` `curl`/`wget`, `0` shell, `0` `lopdf`) |

---

## 2. Stage 6 Jailed PDF Sanitizer Worker (`NEG-04B`, `GC5-04`)

### 2.1 Live Defect Caught & Remediated
- **Observed Live Failure:** Running `pca-pdf-sanitizer-worker:slice54` under the prior seccomp profile blocked `runc` container bootstrap (`open exec fifo /proc/thread-self/fd/7`, `fstatfs`, `getdents64`).
- **Remediation (Human HITL A1):** Updated [`infra/seccomp/pdf-worker.json`](../../infra/seccomp/pdf-worker.json) to a verified **48-syscall** allowlist (`defaultAction: SCMP_ACT_ERRNO`) maintaining strictly **`0` `ioctl`**, **`0` network**, **`0` `clone`**, **`0` `mount`**, **`0` `ptrace`**, and **`0` destructive/metadata filesystem** syscalls (`unlink`/`rename`/`mkdir`/`chmod`/`chown`/`truncate`), paired with `--read-only` rootfs and `noexec,nosuid` `64m` `/tmp`.

### 2.2 Executed Confinement Flags
```text
--network=none --read-only --cap-drop=ALL --security-opt no-new-privileges:true
--security-opt seccomp=infra/seccomp/pdf-worker.json --memory=256m --memory-swap=256m
--cpus=0.5 --user 65534:65534 --tmpfs /tmp:size=64m,noexec,nosuid
```

### 2.3 Live 5/5 Verification Results (`pca-pdf-sanitizer-worker:slice54`)

| # | Synthetic Fixture | Exit Code | Stdout Output | Stderr / Sanitization Result | Wall Time | Verdict |
|---|---|---|---|---|---|---|
| 1 | Clean static PDF with PII `/Author`/`/Creator` metadata | `0` | **`315 B`** valid `%PDF-` | PII `/Author` and `/Creator` metadata stripped | `329 ms` | **`PASS`** |
| 2 | Active `/JavaScript` `/OpenAction` PDF | `1` | **`0 B`** | `{"error":"BLOSSOM_MIME_REJECTED"}` | `333 ms` | **`PASS`** |
| 3 | Active `/Launch` PDF | `1` | **`0 B`** | `{"error":"BLOSSOM_MIME_REJECTED"}` | `350 ms` | **`PASS`** |
| 4 | `201`-page PDF (`> 200`-page ceiling) | `1` | **`0 B`** | `{"error":"BLOSSOM_QUOTA_EXCEEDED"}` | `356 ms` | **`PASS`** |
| 5 | `40 MB` `FlateDecode` decompression bomb | `1` | **`0 B`** | `{"error":"BLOSSOM_QUOTA_EXCEEDED"}` | `384 ms` | **`PASS`** |

---

## 3. Stage 6 Live `ClamAV` Offline-CVD EICAR Detection (`GC5-04`)

### 3.1 Live Defect Caught & Remediated
- **Observed Live Failure:** `clamav/clamav:1.4.2` returned `not found` on Docker Hub.
- **Remediation:** Updated [`infra/compose/docker-compose.byor.yml`](../../infra/compose/docker-compose.byor.yml) and `infra/compose/docker-compose.managed.yml` *(renamed to [`docker-compose.postgres-observability.yml`](../../infra/compose/docker-compose.postgres-observability.yml) per `ADR-0008`)* to verified **`clamav/clamav:1.5.5-debian13-slim`** (multi-arch manifest digest **`sha256:e079692100c1c8b4d615dcecf9f198f192193cd384c66575680859823868676a`**).

### 3.2 Live Offline Verification Results
- **Confinement & Runtime Config:** `CLAMAV_NO_FRESHCLAMD=true` (offline bundled CVD signatures), `--memory=1536m --cpus=1.0`, exact 5 Linux capabilities (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID` after `cap_drop: ALL`), `--security-opt no-new-privileges:true`.
- **Offline Boot to `PONG`:** **`17,167 ms`** (`0` internet signature downloads).
- **Benign Payload Scan:** `stream: OK`.
- **EICAR Test Signature Scan:** **`stream: Eicar-Test-Signature FOUND`** in **`4 ms`** (well inside `<= 60 s` `INT-06` quarantine SLA).
- **Steady-State Footprint:** **`1.051 GiB / 1.5 GiB`** RAM, **`0.01%`** CPU (confirms BYOR `>= 4 GB` RAM floor for `--profile scan-4gb`).

---

## 4. Stage 6 Live BYOR `1 vCPU / 1 GB RAM` Load Benchmark & 500-WS Live Revocation (`GC5-04`, `ADR-0004` §7 #3)

### 4.1 Live Containerized BYOR Load Benchmark (`pca-relay-server:slice54`, SQLite WAL)
Executed against real `pca-relay-server:slice54` constrained strictly to **`--cpus=1.0 --memory=1g --memory-swap=1g --read-only --cap-drop=ALL --security-opt no-new-privileges:true --user 65534:65534`**:

| Benchmark Metric | Observed Measurement | SLO / Target | Verdict |
|---|---|---|---|
| `NEG-02` unauthenticated `REQ` | Blocked with `auth-required: RELAY_AUTH_CHALLENGE_FAILED` (`0` events) | `0` events | **`PASS`** |
| Concurrent real BIP-340 Schnorr `NIP-42` WS connect + `AUTH` | **`500/500`** opened in **`1,223 ms`** (`p50=113.28 ms`, `p95=155.91 ms`, `p99=158.89 ms`) | `>= 500` concurrent WS | **`PASS`** |
| `500/500` `REQ` initial `EOSE` subscribe | `p50=4.26 ms`, `p95=32.38 ms`, `p99=34.35 ms` | `<= 300 ms` p95 | **`PASS`** |
| `100` BIP-340 `NIP-70` `EVENT -> OK` writes under `500`-WS fan-out (`52,000` delivered frames) | **`p50=14.64 ms`**, **`p95=47.20 ms`**, `p99=49.23 ms` | **`<= 150 ms` p95** | **`PASS`** |
| `100` populated `REQ -> EOSE` queries under `500` open WS | **`p50=110.10 ms`**, **`p95=193.35 ms`**, `p99=196.97 ms` | **`<= 300 ms` p95** | **`PASS`** |
| Container cgroup memory / CPU / PIDs / OOM | **`73.55 MiB / 1 GiB` (`7.18%` RAM)**, `2.07%` CPU, `10` PIDs, **`OOMKilled=false`** | `0` OOM kills (`< 1 GiB`) | **`PASS`** |

### 4.2 500-WS Live Member Revocation Latency Benchmark (`NEG-13`, `ADR-0004` §7 #3)
- **Verified Test:** [`services/relay-server/tests/relay_integration_tests.rs:2974`](../../services/relay-server/tests/relay_integration_tests.rs#L2974) (`#[ignore]` `stage6_byor_500_ws_live_revocation_closed_p99_under_100ms`).
- **Workload:** `500` concurrent real TCP loopback `NIP-42` WebSockets, `25` live member revocations (`125` live `CLOSED` frames delivered).
- **Observed Latency:** **`p50 = 0.35 ms`**, **`p95 = 0.77 ms`**, **`p99 = 0.80 ms`** — **PASS** against mandatory **`p99 < 100 ms`** SLO.

---

## 5. Local BYOR Staging Compose Stack, Live Caddy Security Headers & Timed `< 60 s` Single-Action Rollback Drill (`GC5-03` Local, `GC5-08`, `R3.6`)

### 5.1 Live Defect Caught & Remediated
- **Observed Live Failure:** During BYOR Compose bring-up, `relay-server` booted before `caddy` and claimed IPAM address `172.29.0.2` (`172.30.0.2` in Managed), causing `caddy`'s static IP assignment to fail with `Address already in use`.
- **Remediation:** Pinned explicit static IPs (`caddy .2`, `relay-server .10`, `ntfy .20`) and reserved dynamic IPAM range `ip_range: .64/26` on `edge_net` / `ops_net` across both [`infra/compose/docker-compose.byor.yml`](../../infra/compose/docker-compose.byor.yml) and `infra/compose/docker-compose.managed.yml` *(renamed to [`docker-compose.postgres-observability.yml`](../../infra/compose/docker-compose.postgres-observability.yml) per `ADR-0008`)* (`docker compose config -q` passed on both).

### 5.2 Live Caddy Edge Security Verification (`caddy:2.9.1-alpine` + `Caddyfile.local`)
- **Pinned Proxy IP:** Verified `caddy` assigned `172.29.0.2` matching `PCA_TRUSTED_PROXY_IP`.
- **`/app/` Web Companion:** HTTP `200`, HTTP `Content-Security-Policy` containing `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Server` header stripped.
- **Primary Origin External `404` Blocks (`6/6` PASS):** `/metrics`, `/readyz`, `/healthz`, `/health/live`, `/health/ready`, `/blossom/upload` all returned HTTP `404`.
- **Isolated Blossom Media Origin (`:18081`):** Unauthenticated read logged `unauth_status=401` (`0` media payload bytes), `Content-Security-Policy: "default-src 'none'; sandbox"`, `nosniff=ok`, and `5/5` blocked non-Blossom routes returned HTTP `404`, with `Referrer-Policy: no-referrer` asserted in the `verifyExternalEdge` check (`Caddyfile.local` media server block).
- **Live `NEG-02` Over Caddy WS Proxy:** Unauthenticated `REQ` returned `CLOSED` `auth-required: RELAY_AUTH_CHALLENGE_FAILED` (`0` events).

### 5.3 Timed Single-Action Rollback Drill Evidence (`R3.6` / `GC5-08`)

- **Drill Date (UTC):** `2026-12-15`
- **Target Environment:** `Local Docker Desktop Staging (Engine 28.3.0, BYOR Compose + Caddyfile.local)`
- **Pre-Rollback Release `N` Image ID:** `sha256:64414530eb3c`
- **Rollback Target `N-1` Image ID:** `sha256:16069ca7da70` (`pca-relay-server:slice54`, full ID `sha256:16069ca7da70004e316add7b21adf1958d91f1cd6045de349e202911b4676fa9`)
- **Active Schema Version (Expand-Only Retained — `0` `migrate down` Executed):** `0002_handles_profiles_and_zaps.sql` (`SQLite WAL`)
- **Executed Single-Action Command:** `docker compose --env-file ... up -d --no-deps --force-recreate relay-server`
- **Total Wall-Clock Recovery Time (`T1 - T0`):** **`1.32 seconds`** *(Pass Criterion: **`< 60 s`** — includes `/relay-server --healthcheck` `0`, Caddy `NIP-11` `200`, headers/404s, Blossom `401`, and `NEG-02` re-verification!)*

| # | Post-Rollback Verification Check (`CANARY_SLO_AND_ROLLBACK_RUNBOOK.md` §5.3) | Observed Result | Verdict |
|---|---|---|---|
| 1 | Running container restored to `N-1` (`sha256:16069ca7da70`), `/relay-server --healthcheck` exit `0`, Caddy `NIP-11` `200` | Verified within `1.32 s` total drill window | **`PASS`** |
| 2 | External primary origin `/metrics`, `/readyz`, `/healthz`, `/health/live`, `/health/ready`, `/blossom/upload` == `404` | `6/6` returned `404`; `/app/` CSP/Referrer-Policy/nosniff & `-Server` intact | **`PASS`** |
| 3 | Synthetic `NEG-02` unauth `REQ` over Caddy WS proxy | `CLOSED` `auth-required: RELAY_AUTH_CHALLENGE_FAILED` (`0` events) | **`PASS`** |
| 4 | Synthetic unauth Blossom `GET` on isolated media origin (`:18081`) | HTTP `401` (`0` media payload bytes), `CSP: default-src 'none'; sandbox`, `nosniff`, `5/5` non-Blossom routes `404` | **`PASS`** |
| 5 | Expand-only schema retained (`0` `migrate down` executed) | `0002_handles_profiles_and_zaps.sql` retained intact across recreate | **`PASS`** |

---

## 6. Live Stage-2 OTel Collector (`0.120.0`) 16-Class R3.3 Redaction Verification (`GC5-06`)

- **Verified Image & Digest:** `otel/opentelemetry-collector-contrib:0.120.0` (`sha256:85ac41c2db88d0df9bd6145e608a3cb023f5d8443868adbfbbf66efb51087917`).
- **Live Config Boot:** Booted verbatim with committed [`infra/compose/otel-collector.yaml`](../../infra/compose/otel-collector.yaml) containing all **135 OTTL statements** (`0` syntax or startup errors).
- **Live 16-Class Decoy Injection:** Injected **`18` synthetic decoy secrets across all `16` Pillar R3.3 deny-list classes** into string `body`, `attributes`, and `resource.attributes` via OTLP HTTP `:4318/v1/logs`.
- **Downstream VictoriaLogs Receiver Observation:** **`0` leaked decoy bytes** persisted downstream, while non-PII diagnostic keys (`error_code`, `trace_id`, `community_slug`) were preserved intact -> **`PASS`**.

---

## 7. Milestone 1B Live Remote BYOR Node Operational Evidence (`2026-12-17`, Baseline Commit `9d33a2d`)

### 7.1 Remote BYOR Linux Host Provisioning & Live Container Footprint
- **Zero Cloud Lock-In Architecture:** Standard Ubuntu `24.04 LTS` + portable Docker Compose (`infra/compose/docker-compose.byor.yml`), transferable to any Linux VPS with zero cloud-proprietary dependencies.
- **Provisioned Host:** GCP Compute Engine `bb-kimbo-relay-01` (`e2-small`: 2 vCPU shared, 2 GB RAM, 30 GB disk + 2 GB swapfile for initial cold Rust build, `europe-west4-a`, Ubuntu `24.04 LTS`), `ufw` active (`22/tcp`, `80/tcp`, `443/tcp`, `443/udp` only), `fail2ban` active, static IPv4 (`bb-kimbo-relay-ip`).
- **Isolated DNS Origins (`ADR-0004`):** `relay.bitcoinbabies.com` (primary relay + `/app/` companion) and `media.bitcoinbabies.com` (strictly isolated Blossom media origin).
- **Live Steady-State Container Footprint (`docker stats --no-stream`):**

| Container | Image / Pin & Confinement | Steady-State RAM / Limit | CPU | Live Status / Notes |
|---|---|---|---|---|
| **`compose-relay-server-1`** | `pca-relay-server:m1a-9d33a2d` (`FROM scratch`, `uid=65534`, `read_only`, `cap_drop=ALL`) | **`1.648 MiB / 512 MiB` (`0.32%`)** | `0.00%` | **`healthy`** (`1.461 MiB` initial) |
| **`compose-caddy-1`** | `caddy@sha256:b4e3952384eb9524a887633ce65c752dd7c71314d2c2acf98cd5c715aaa534f0` | **`14.3 MiB / 128 MiB` (`11.17%`)** | `0.00%` | Active (`46.2 MiB` during initial ACME issuance) |
| **Combined Live Node Footprint** | — | **`~15.95 MiB`** | `0.00%` | Steady-state production BYOR footprint |

### 7.2 `GC5-03` Live Public ACME TLS 1.3, CSP, SRI `/app/`, Isolated Media Origin & Live `wss://` `NEG-02` (`PASS` — `2026-12-17`)
- **Public Let's Encrypt ACME `TLSv1.3` (Both Origins):** Both `relay.bitcoinbabies.com` and `media.bitcoinbabies.com` negotiated **Let's Encrypt `TLSv1.3`** (`TLS_AES_128_GCM_SHA256`, `ssl_verify_result=0`, `89.9` days remaining valid through `2027-03-17`), HTTP/3 `Alt-Svc: h3=":443"`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and `-Server` stripped.
- **TLS 1.1 Fail-Closed Rejection (Both Origins):** Both `relay.bitcoinbabies.com` and `media.bitcoinbabies.com` rejected TLS 1.1 with `ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION`.
- **Live `NIP-11` (`https://relay.bitcoinbabies.com/`):** HTTP `200`, `auth_required: true`, `restricted_writes: true`, `relay_auth_mode: closed_nip42_req_event`, `blossom_url: https://media.bitcoinbabies.com`, `directory_card.name: "Bitcoin Babies · Kimbo, Ruiru"`, `approx_member_count: 1`, `local_currency: "KES"`.
- **Live `wss://relay.bitcoinbabies.com` (`NEG-02`):** Issued `["AUTH","<64hex>"]` challenge and fail-closed rejected unauthenticated `REQ` with `["CLOSED","probe","auth-required: RELAY_AUTH_CHALLENGE_FAILED"]` (`0` leaked events).
- **Live `/app/` SRI Web Companion (`https://relay.bitcoinbabies.com/app/`):**
  - HTTP `200`, `<title>Kijiji — Sovereign Community Companion</title>`, `integrity="sha384-lYfYPVhu+vh2zYtRmYZADbVvs4pHpefC0kNAFcFVEFlmP3BR+0/ROxeGEQ0ilYBC"`.
  - Security headers verified live: `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Permissions-Policy: geolocation=(), microphone=(), camera=(), interest-cohort=()`, `X-Content-Type-Options: nosniff`.
- **External `404` Hard-Blocks (`relay.bitcoinbabies.com`):** `/metrics`, `/healthz`, `/readyz`, `/blossom/test` -> all returned HTTP `404`.
- **Isolated Blossom Media Origin (`https://media.bitcoinbabies.com`):**
  - `/blossom/<64hex>` -> HTTP **`401 Unauthorized`** with `Content-Security-Policy: default-src 'none'; sandbox`, `nosniff`, `no-referrer`.
  - Non-Blossom routes `/`, `/ws`, `/api/v1/test`, `/metrics`, `/app/` -> all returned HTTP **`404`**.

### 7.3 `GC5-08` Timed Remote Single-Action Rollback Drill (`PASS` — `2026-12-17`)
- **Drill Date (UTC):** `2026-12-17`
- **Target Environment:** Remote BYOR Linux host `bb-kimbo-relay-01` (`relay.bitcoinbabies.com` / `media.bitcoinbabies.com`, Ubuntu `24.04 LTS`, `infra/compose/docker-compose.byor.yml`)
- **Pinned Rollback Baseline (`chmod 600` `.env.rollback`):**
  - `pca-relay-server:m1a-9d33a2d` (`sha256:de8c8b42baac59e06dd61092ff5d16acc130fdec49d32c03ee67cf1af65aa582`)
  - `caddy@sha256:b4e3952384eb9524a887633ce65c752dd7c71314d2c2acf98cd5c715aaa534f0`
- **Promoted Canary Image (`Release N`):** `pca-relay-server:m1b-canary-drill` (`sha256:e9d127c0fa310f0313547fa0f1bf4d9e04b5d3236ba5dd1e2d8a39e09a0b3754`) — confirmed active container image ID change prior to rollback trigger.
- **Executed Single-Action Rollback Command:**
  ```text
  docker compose --env-file infra/compose/.env.rollback -f infra/compose/docker-compose.byor.yml up -d --no-build --force-recreate relay-server
  ```
- **Observed Total Elapsed Time (recreate -> `healthy` -> live HTTPS `NIP-11` `200 OK` through Caddy):** **`6.054 seconds` (`6,054 ms`)** *(Pass Criterion: **`< 60 s`** `R3.6` SLA)*.
- **Post-Rollback Integrity:** Restored exact baseline image ID `sha256:de8c8b42baac59e06dd61092ff5d16acc130fdec49d32c03ee67cf1af65aa582` (`sha256:de8c8b42baac...`) with zero `migrate down` executed and zero data loss.

### 7.4 `GC5-07` Off-Host Online SQLite WAL Backup & Isolated Restore Proof + Live Soak `T0` Start (`BACKUP/RESTORE VERIFIED + T0 SOAK ACTIVE — 24–72 h ACCRUING`)
- **Online SQLite `.backup` (Zero Downtime):** Executed safe online SQLite `.backup` without stopping live `relay-server`:
  - Backup artifact size: **`131,072` bytes**.
  - `PRAGMA integrity_check = ok`.
  - Schema & row verification: all **`9/9`** canonical schema tables verified, including `backup_tombstone_ledger` (`0` tombstones) and `community_members` (`1` owner row).
- **Bit-for-Bit Off-Host Transfer Parity:** On-host and off-host `SHA-256` matched verbatim:
  - **`3086cfeb7b9ea51852bc155d438ef090c0c898daaa6b0c10ea3419a94b3d4f98`**
- **Isolated Restore Container Verification:** Booted ephemeral `FROM scratch` `pca-relay-server:m1a-9d33a2d` (`--network=none --read-only --user 65534:65534 --cap-drop=ALL`) against the copied backup -> `/relay-server --healthcheck` exited **`0`** (`RESTORE_HEALTHCHECK_EXIT=0`), then removed cleanly with zero lingering containers.
- **Live Soak `T0` Start (`2026-12-17T10:41:51Z`):**
  - Verified all **5 fail-closed boot flags** `true`.
  - Verified all **9 `FF_*` feature flags** explicitly inside the running container, including **`FF_PUSH_BRIDGE_ENABLED=false`** per Accepted [`ADR-0006`](../adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) Pilot #1 deferred Push policy *(zero unverified `"7/7"` probe claims)*.
  - Live TLS certificate remaining lifetime: **`89.9` days** (`> 21 d` SLO).
  - **Honest Soak Status:** Continuous `24–72 h` remote soak window is **actively accruing** on `bb-kimbo-relay-01` from **`T0 = 2026-12-17T10:41:51Z`** — **NOT** claimed complete until `>= 24 h` elapsed and verified clean.

### 7.5 `GC5-05` Opt-In `live-tls`, `live-relay-tls` & Spark Bitcoin-Only Gate Re-Verification (`9d33a2d` — `LOCAL + LIVE-TLS PASS / LIVE REGTEST SPARK E2E OPEN`)
- **Verified on `9d33a2d`:**
  - `just check-live-tls-offline`: **`15+8`** `wallet-spark` + **`4+5+2+1`** `relay-sync` tests `PASS` (`0` OpenSSL/`aws-lc`/reqwest leaks).
  - `node scripts/check_spark_bitcoin_only.mjs`: `SEC-P3-05` 4-gate `PASS`.
  - Live `TLSv1.3` `wss://relay.bitcoinbabies.com` handshake verified directly against the remote BYOR node.
- **Honest Open Item:** Live end-to-end Regtest Spark send/receive payment reconciliation flow with runtime `PCA_BREEZ_API_KEY` remains open for **Milestone 2** live client wallet integration (zero Mainnet sats).

---

## 8. Transparent Remaining Pre-Go-Live Items & Verifier Sign-Off Ledger

Per `00-core-governance.md` #6 (zero unverified claims), the table below tracks pre-go-live items across **Slice 5.4c**, **Slice 5.4d**, **Milestone 1B Remote BYOR Node**, and **Milestone 2 / Release Candidate** prior to any Production Go-Live decision:

| Gate ID | Pre-Go-Live Milestone / Remaining Item | Target Track | Status |
|---|---|---|---|
| **`GC5-03`** | Live public Let's Encrypt `TLSv1.3` (`89.9 d`), TLS 1.1 fail-closed rejection, HSTS, HTTP/3, live `NIP-11`, live `wss://` `NEG-02` (`0` leaks), SRI `/app/` + full CSP/Referrer/Permissions headers, external `404` hard-blocks, and isolated `media.bitcoinbabies.com` `401` + sandbox CSP verified on `bb-kimbo-relay-01` (`9d33a2d`, §7.2). Permanent Kijiji brand domain cutover & Milestone 1B independent verifier sign-off remain prior to Production Go-Live. | Milestone 1B / Remote BYOR | **`PASS (LIVE REMOTE VERIFIED — 2026-12-17)`** |
| **`GC5-08`** | Timed single-action remote rollback drill on `bb-kimbo-relay-01` (`m1b-canary-drill` -> pinned `m1a-9d33a2d` via `chmod 600` `.env.rollback`) completed in **`6.054 s` (`6,054 ms`)** (`< 60 s` `R3.6` SLA, `0` `migrate down`, `0` data loss, §7.3; local drill `1.32 s`, §5.3). Milestone 1B independent verifier sign-off pending. | Milestone 1B / Remote BYOR | **`PASS (REMOTE 6.054 s — 2026-12-17)`** |
| **`GC5-07`** | Online SQLite WAL `.backup` (`131,072` B, `PRAGMA integrity_check = ok`, `9/9` tables), verbatim off-host `SHA-256` parity (`3086cfeb...`), isolated `FROM scratch` restore (`RESTORE_HEALTHCHECK_EXIT=0`), and live soak `T0` start (`2026-12-17T10:41:51Z`, 5 fail-closed boot flags `true`, all 9 `FF_*` flags incl. `FF_PUSH_BRIDGE_ENABLED=false` per `ADR-0006`) verified (§7.4). Continuous **`24–72 h`** soak window actively accruing (not claimed complete until `>= 24 h` elapsed). | Milestone 1B / Remote BYOR | **`BACKUP/RESTORE VERIFIED + T0 SOAK ACTIVE — 24–72 h ACCRUING`** |
| **`GC5-05`** | Re-verified on `9d33a2d`: `just check-live-tls-offline` (`15+8` wallet-spark + `4+5+2+1` relay-sync PASS, `0` OpenSSL/`aws-lc`/reqwest leaks), `node scripts/check_spark_bitcoin_only.mjs` (`SEC-P3-05` 4-gate PASS), and live `TLSv1.3` `wss://relay.bitcoinbabies.com` handshake (§7.5). Live end-to-end Regtest Spark send/receive payment reconciliation flow with runtime `PCA_BREEZ_API_KEY` remains open for Milestone 2 live client wallet integration (zero Mainnet sats). | Milestone 1B -> Milestone 2 | **`LOCAL + LIVE-TLS PASS / LIVE REGTEST SPARK E2E OPEN`** |
| **`GC5-02`** | Live remote GitHub Actions CI run across Jobs **1, 2, 2b, and 3** on [`https://github.com/Rindingvijk/Kijiji`](https://github.com/Rindingvijk/Kijiji) (`origin/master`, commit `a971b98`, Run [`49678467308`](https://github.com/Rindingvijk/Kijiji/actions/runs/49678467308): `4/4` `success` — Job 1 `10 s`, Job 2 `4m 50s` incl. live Linux `cargo-deny --all-features --locked` & ELF64 `17/0`, Job 2b `3m 12s`, Job 3 `4m 58s`; `0` secrets, `permissions: contents: read`, `19/19` SHA-40 pins; pre-push 22-commit history `0`-secret audit) + `master` branch protection (`strict=true`, all 4 job contexts `app_id: 15368`, `allow_force_pushes: false`, `allow_deletions: false`, `enforce_admins: false`; unanimous `4/4 PASS`: [`sec`](../reviews/sec-phase5-slice54c-gate.md) · [`cr`](../reviews/cr-phase5-slice54c-gate.md) · [`qa`](../reviews/qa-phase5-slice54c-gate.md) · [`ops`](../reviews/ops-phase5-slice54c-gate.md)) | Slice 5.4c | **`PASS` (4/4 — 2026-12-16)** |
| **`GC5-09`** | Slice 5.4d (`1e81276`, unanimous `4/4 PASS`): Clean-room `--network=none` dual-container FOSS Android APK build proved `SHA-256(A) == SHA-256(B)`, `0` GMS/FCM, `17/0` ELF exports, `0` CI signing keys ([`REPRODUCIBLE_RELEASE_AND_SIGNING_RUNBOOK.md`](REPRODUCIBLE_RELEASE_AND_SIGNING_RUNBOOK.md) §5). Milestone 2 live Android client + `org.kijiji.community` APK repro refresh, permanent Kijiji brand domain, and offline hardware signing ceremony (`Q5`: `APK v2+v3`, `SHA256SUMS.txt`, `.asc`, `.minisig`, Nostr `kind:30063` release event) remain pending Release Candidate cut. | Slice 5.4d -> Milestone 2 / RC | **`UNSIGNED REPRO PASS (4/4) / M2 REFRESH & RC SIGNING PENDING Q5`** |
| **`GC5-10`** | Final `GC5-01`–`GC5-10` Release Readiness Report ([`PHASE_5_RELEASE_READINESS_REPORT.md`](PHASE_5_RELEASE_READINESS_REPORT.md) — strictly **`HOLD`** until `24–72 h` soak completes [`GC5-07`], live Regtest Spark E2E runs [`GC5-05` / Milestone 2], Milestone 2 live Android client + `org.kijiji.community` APK repro refresh [`GC5-09`] + permanent Kijiji brand domain + air-gapped `Q5` hardware signing complete, and Human Operator Ramon Korpel signs off Production Go-Live) | Phase 5 Exit | **`HOLD`** |

### Independent Verifier Sign-Off (`author != verifier`)
- **`deploy-ops` Evidence Author (Slices 5.4a–5.4b Local Staging & Stage 6):** `RECORDED — 2026-12-15` *(does not self-approve)*
- **`deploy-ops` Evidence Author (Milestone 1B Remote BYOR Node, `9d33a2d`):** `RECORDED — 2026-12-17` *(does not self-approve; independent verifier gate pending)*
- **`qa-strategist` Independent Verification:** `[x] Slice 5.4a–5.4b PASS — 2026-12-15` ([`qa-phase5-slice54ab-gate.md`](../reviews/qa-phase5-slice54ab-gate.md)) · `[ ] Milestone 1B & 24–72 h Soak Gate Pending`
- **`code-reviewer` Independent Verification:** `[x] Slice 5.4a–5.4b PASS — 2026-12-15` ([`cr-phase5-slice54ab-gate.md`](../reviews/cr-phase5-slice54ab-gate.md)) · `[ ] Milestone 1B Gate Pending`
- **`security-auditor` Independent Verification:** `[x] Slice 5.4a–5.4b PASS — 2026-12-15` ([`sec-phase5-slice54ab-gate.md`](../reviews/sec-phase5-slice54ab-gate.md)) · `[ ] Milestone 1B Gate Pending`
- **`deploy-ops` Independent Verification (`author != verifier`):** `[x] Slice 5.4a–5.4b PASS — 2026-12-15` ([`ops-phase5-slice54ab-gate.md`](../reviews/ops-phase5-slice54ab-gate.md)) · `[ ] Milestone 1B & 24–72 h Soak Gate Pending`
- **Human Operator Ramon Korpel (`GC5-08` / `GC5-10`):** `[ ] PENDING HUMAN OPERATOR PRODUCTION GO-LIVE SIGN-OFF` *(Overall Status strictly **`HOLD`**)*
