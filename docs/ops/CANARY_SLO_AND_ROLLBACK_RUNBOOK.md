# Canary Promotion, SLO Alerting, Kill-Switch & Single-Action Rollback Runbook (`Project_Communty_App`)

- **Document Status:** `Phase 5 Slice 5.1 Operational Runbook — Ready for Independent Verification (code-reviewer, security-auditor)`
- **Owner Role:** `deploy-ops` *(Exclusive Write Path: `docs/ops/**`; independent review required per `author != verifier`)*
- **Date (UTC):** `2026-12-15`
- **Signed-Off Phase 4 Baseline Commit:** `08f84a6`
- **Accepted ADRs Honored (`0` deviations):** `ADR-0001`, [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md), [`ADR-0003`](../adr/ADR-0003-non-custodial-wallet-and-nostr-protocol-stack.md), [`ADR-0004`](../adr/ADR-0004-community-relay-and-blossom-stack.md), [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md)
- **Companion & Governing References:**
  - [`docs/ops/STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md`](STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md) *(Local Docker Desktop Staging, Sovereign BYOR VPS, Backups/Tombstones, Sovereign Exit & Local Release Pre-Flight)*
  - [`docs/ops/PHASE_5_EXECUTION_PLAN.md`](PHASE_5_EXECUTION_PLAN.md) *(§2.2–§2.4 Observability/Kill Switches, §5.2 Staging Soak & `< 60 s` Rollback, §5.4 Go-Live Gates `GC5-01`–`GC5-10`, §5.5 Controlled R3 Activation)*
  - [`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](DEPLOYMENT_AND_ROLLBACK_BASELINE.md) *(Pillar R3.5, Pillar R3.6 & Production Release Gate)*
  - [`docs/ops/PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](PHASE_2_INTEGRATION_OPS_AND_SLAS.md) *(§1.4 Kill Switches, §5.1 Health Probes, §5.2 7 Synthetic Canaries, §5.3 Alerting Matrix, §5.4 Pillar R3.3 Redaction)*
  - [`docs/ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md`](PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md) *(§4.2 Sovereign Observability, §4.3 Canary Rings & `< 60 s` Rollback)*
  - [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) *(Pillars `R3.3`, `R3.5`, `R3.6`)*
  - Infra & Code Baselines: [`infra/compose/alerts/slo_rules.yml`](../../infra/compose/alerts/slo_rules.yml), [`infra/compose/prometheus.yml`](../../infra/compose/prometheus.yml), [`infra/compose/otel-collector.yaml`](../../infra/compose/otel-collector.yaml), [`infra/compose/docker-compose.byor.yml`](../../infra/compose/docker-compose.byor.yml), [`infra/compose/docker-compose.managed.yml`](../../infra/compose/docker-compose.managed.yml), [`crates/core-redaction/src/lib.rs`](../../crates/core-redaction/src/lib.rs), [`services/relay-server/src/tombstone_ledger.rs`](../../services/relay-server/src/tombstone_ledger.rs), [`services/relay-server/src/main.rs`](../../services/relay-server/src/main.rs), [`services/relay-server/src/startup_preflight.rs`](../../services/relay-server/src/startup_preflight.rs).

---

## 1. Staged Canary Promotion Rings (Ring 0 -> Ring 1 -> Ring 2)

Every release artifact MUST be an immutable `@sha256:`-pinned OCI image that has passed Track 4 local/CI pre-flight ([`STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md`](STAGING_AND_BYOR_DEPLOYMENT_RUNBOOK.md) Track 4) and independent `code-reviewer`, `qa-strategist`, and `security-auditor` gates (`author != verifier`). Promotion proceeds strictly sequentially with **zero unattended production cutovers**:

```mermaid
flowchart LR
    PF["Pre-Flight & Gates\nverify-r3-gate + verify-web-build-sri\ncode-reviewer + qa + security PASS"] --> R0["Ring 0: Internal / Staging\nSynthetic Data Only (0 PII, 0 Mainnet Sats)\nSoak: 24h-72h (Initial) / 15m (Routine)"]
    R0 -->|"All 7 Probes Green +\n<60s Rollback Verified +\nHuman Go-Live Approval"| R1["Ring 1: Pilot Cohort\nPilot #1 BYOR VPS / 5% Opt-In Managed\nSoak: 24h-72h (Initial) / 60m (Routine)"]
    R1 -->|"SLOs Green + 0 P0/P1 +\nHuman Promotion Sign-Off"| R2["Ring 2: Full Community\n25% (24h/2h) -> 100% Rollout\n>=7d Clean Prod -> R3 Tier-3 Eligible"]
    R0 -.->|"Any P0 / Probe Fail"| HALT["AUTO-HALT & <60s ROLLBACK\nPin @sha256:<PREV>\nPage Human + security-auditor"]
    R1 -.->|"P0 Auto-Rollback / P1 Halt"| HALT
    R2 -.->|"P0 Auto-Rollback / P1 Halt"| HALT
```

### 1.1 Exact Ring Soak Windows, Promotion Gates & Automatic Halt Criteria

| Promotion Ring | Traffic Scope & Environment | Minimum Soak Duration | Mandatory Promotion Pass Gate | Automatic Halt & Immediate Rollback Criteria |
|---|---|---|---|---|
| **Ring 0 — Internal / Staging Ring** | Local Docker Desktop Staging (BYOR + Managed) -> Staging Host. **100% synthetic community data (`0` real member PII, `0` Mainnet sats; Slice 5.3 Signet/Testnet ONLY).** | **Initial Release / Go-Live (`GC5-07`):** **`24h`** *(fast pilot)* to **`72h`** *(broad public launch)*.<br>**Routine Managed Patch:** `>= 15 min` synthetic canary tenant soak. | • All **7 continuous synthetic probes** (§2) green (`0` `P0`/`P1` failures).<br>• Internal `GET /readyz == 200`, `pca_telemetry_redaction_halt == 0`, external `/metrics` & `/readyz` == `404`.<br>• Live Stage-1 + Stage-2 R3.3 decoy redaction & halt/reset drill passed (`0` leaked PII bytes).<br>• Timed **`< 60 s` `@sha256:` rollback drill** (§5) passed & logged.<br>• Unanimous `PASS` from `code-reviewer`, `qa-strategist`, `security-auditor`, `deploy-ops` + **Human Operator** sign-off. | **Any** synthetic probe failure, **any** `5xx`, **any** `pca_telemetry_redaction_halt == 1`, or failed `< 60 s` rollback drill -> **immediate promotion block** (`0` real members exposed). |
| **Ring 1 — Pilot Cohort Ring** | **Pilot #1 Sovereign BYOR VPS** (Hetzner `CAX11`/`CX22` per Decision **A1**) and/or **`5%`** opt-in early-adopter Managed communities. | **Initial Pilot Cohort:** **`24h`–`72h`** continuous clean soak.<br>**Routine Managed Release:** `>= 60 min` soak. | • HTTP/WS `5xx < 0.5%`.<br>• `NIP-42` auth failure rate `< 2%`.<br>• Server latency: `EVENT -> OK p95 <= 150 ms`, `REQ -> EOSE p95 <= 300 ms`, live role revocation `CLOSED p99 < 100 ms`.<br>• `0` OOM kills (`mem < 85%` BYOR envelope), `0` `P0`/`P1` alerts, backup freshness `<= 30 min`, `0` Tombstone anomalies.<br>• **Explicit Human Operator** sign-off to advance to Ring 2. | **`P0` Immediate Auto-Rollback + Isolate (`0` tolerance):** Any `NEG-02` unauth `REQ` leak (`> 0` events), Class B-1 unauth `GET == 200`, blind push content leak, `pca_telemetry_redaction_halt == 1`, or Tombstone resurrection (`> 0`).<br>**Auto-Halt & Page Human (`P1`):** `5xx > 1%` (`5m`), `NIP-42` auth fail `> 5%` (`5m`) or `> 50/min`, `REQ -> EOSE p95 > 500 ms` (`5m`), `RelayDown`, `WsConnectionSaturation`, disk `>= 90%` (`>= 95%` auto-trips `FF_BLOSSOM_UPLOADS_ENABLED=false`), `INT-06` DLQ `> 0`, or fiat staleness `> 2h`. |
| **Ring 2 — Full Community Rollout** | **`25%` -> `100%`** Managed communities + signed BYOR public release channel (`SHA256SUMS.txt` + `.asc` + `.minisig` + Nostr release event). | **Initial Launch:** `25%` for **`24h`** -> `100%` monitored through **`72h`**.<br>**Routine Managed Release:** `25%` for `2h` -> `100%`. | • All Golden SLOs green across `24h`–`72h` window.<br>• Encrypted off-host backup + Tombstone Ledger replay verified (`RPO <= 15 min`, `RTO <= 4 h`).<br>• **`>= 7` consecutive clean production days** with `0` `TELEMETRY_REDACTION_BREACH` events required before controlled Tier-3-only R3 HITL activation (`PHASE_5_EXECUTION_PLAN.md` §5.5). | Identical `P0` auto-rollback + isolate and `P1` auto-halt triggers as Ring 1; immediate escalation to **Human Operator** + `security-auditor` and automatic suspension of any R3 triage automation. |

---

## 2. The 7 Continuous Synthetic Probes (`PHASE_2_INTEGRATION_OPS_AND_SLAS.md` §5.2)

All 7 probes execute strictly with isolated synthetic test keys and synthetic fixtures (**zero real member PII, zero live Mainnet sats**).

| # | Synthetic Probe Name | Check Interval | Exact Probe Action & Pass Assertion | Alert Severity & Automated / Operator Action |
|---|---|---|---|---|
| **1** | **Fail-Closed `NIP-42` Security Canary (`NEG-02` Live)** | Every **`5 min`** per tenant / staging relay | Opens `wss://relay.<host>/ws` and tests: (a) an unauthenticated `["REQ","probe-unauth",{"limit":5}]`, AND (b) a non-member `NIP-42` `["AUTH", <kind:22242>]` handshake.<br>**PASS:** (a) MUST return `["CLOSED", "probe-unauth", "auth-required: RELAY_AUTH_CHALLENGE_FAILED"]` with strictly **`0` `EVENT` frames**; (b) MUST return `["OK", "<id>", false, "restricted: RELAY_MEMBERSHIP_DENIED"]` and immediately close the socket with strictly **`0` `EVENT` frames** (`services/relay-server/src/ws_transport/mod.rs`). | **`P0 Critical`** (`FailClosedSecurityLeak`) on `> 0` events returned -> **Immediate auto-isolate** affected relay/route, execute `< 60 s` rollback (§5), page **Human Operator** & `security-auditor`. |
| **2** | **Authenticated `NIP-42` `OK`/`EOSE` SLO Canary** | Every **`60 s`** | Connects to `wss://relay.<host>/ws` with synthetic admitted probe key, signs `NIP-42` `kind:22242` challenge (`NIP42_MAX_SKEW_SECONDS = 300`, `60 s` challenge TTL), publishes ephemeral health ping, and reads back via `REQ`.<br>**PASS:** `EVENT -> OK <= 150 ms` server p95 AND `REQ -> EOSE <= 300 ms` server p95 (`0` auth/transport errors). | **`P1 High`** (`RelayDown` / `RelayErrorRateHigh` / latency SLO breach) on **`3` consecutive breaches** -> inspect `/readyz`, `/metrics`, host NTP clock skew, and recent deploy digest. |
| **3** | **Class B-1 Private Blossom Auth, Hash & Header Canary** | Every **`5 min`** | Probes synthetic Class B-1 blob at `https://media.<host>/blossom/<synthetic_sha256>` *(authenticated `BUD-11` `GET`/`DELETE` MUST target `/blossom/<sha256>` to match `relay-server`'s signed `u`-tag path check)*:<br>(a) Unauthenticated `GET /blossom/<synthetic_sha256>` **MUST** return HTTP **`401 Unauthorized`** with JSON error `{"error":"RELAY_AUTH_CHALLENGE_FAILED"}` and strictly **`0` media payload bytes** *(do **NOT** assert `Content-Length: 0` — the JSON error body itself is ~41 bytes)*.<br>(b) `BUD-11` authenticated `GET /blossom/<synthetic_sha256>` **MUST** return `200`, byte-for-byte `SHA-256` match, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Referrer-Policy: no-referrer`, and `Cache-Control: private, no-store`. | **`P0 Critical`** (`FailClosedSecurityLeak`) if unauth `GET` returns `200` -> auto-isolate `media.<host>` & page **Human Operator** + `security-auditor`.<br>**`P1 High`** on hash mismatch, missing security headers, or availability failure. |
| **4** | **Blind Push 3-Field Zero-Content Canary (`INT-02`)** | Every **`5 min`** | Triggers synthetic wakeup to isolated test handle and inspects dispatched JSON payload.<br>**PASS:** Delivery `<= 5 s` AND payload matches strictly the locked **3-field allowlist** `{"type":"wake","wake_id":"<opaque_uuid>","issued_at_bucket":<unix_minute>}` (`<= 256 bytes`, `0` extra keys, `0` message bodies, `0` sat/fiat amounts, `0` sender/community names, `0` IP logs). | **`P0 Critical`** (`FailClosedSecurityLeak`) on ANY schema leak (`> 3` keys or content present) -> trip `FF_PUSH_BRIDGE_ENABLED=false` immediately & page `security-auditor` + **Human Operator**.<br>**`P1 High`** on dispatch lag `> 30 s` or queue `> 5,000`. |
| **5** | **Fiat Rate Freshness & Cross-Source Divergence Canary (`INT-04c`)** | Every **`5 min`** | Queries cached rates for all 6 active currencies (`KSH`/`KES`, `BIF`, `PKR`, `USD`, `EUR`, `ZAR`).<br>**PASS:** Every currency has `age <= 30 min` (`<= 1,800 s`; client amber stale warning triggers at `> 3,600 s`, sats-only mode at `> 86,400 s`) AND cross-source divergence (`Yadio.io` vs `CoinGecko`) **`<= 5%`**. | **`P2 Warning`** (`age > 45 min` or `1` source down).<br>**`P1 High`** (`FiatRateStaleOrDivergent`) at **`age > 2 h` (`7,200 s`)** OR `> 5%` divergence sustained `>= 15 min` -> hold prior median + engage `FF_FIAT_RATE_SECONDARY_ONLY=true`. |
| **6** | **Testnet/Signet HTTPS LNURL-Pay & Spark SSP Non-Spending Canary (`INT-04b`)** | Every **`2 min`** | Executes non-spending HTTPS `GET https://relay.<host>/.well-known/lnurlp/<synthetic_handle>` + Spark SO/SSP Testnet/Signet liveness check (**`0` sats spent**).<br>**PASS:** `200 OK`, valid `tag: "payRequest"`, whole-sat `minSendable`/`maxSendable`, `http://` rejected, Spark SSP reachable (`p95 <= 5 s`). | **`P2 Warning`** (`p95 > 5 s` or `error > 2%` over `5m`).<br>**`P1 High`** (`SparkOrLnurlDegraded`) on `error >= 5%` over `5m` OR `p95 > 8 s` -> open wallet-rail CB cleanly; escalate to **Human Operator** if Spark SO/SSP outage `> 15 min`. |
| **7** | **TLS Certificate TTL & Encrypted Backup Freshness Canary** | TLS: every **`6 h`**<br>Backup: every **`15 min`** | Checks X.509 cert expiry on **both** `relay.<host>` AND `media.<host>` (TLS `>= 1.2/1.3`) AND verifies latest off-host AEAD-encrypted incremental backup completion timestamp.<br>**PASS:** TLS cert TTL **`> 21 days`** AND backup age **`<= 30 min`** (protecting `RPO <= 15 min`). | **`P2 Warning`** (`TLS TTL < 21 d` OR `backup age > 30 min`).<br>**`P1 High`** (`BackupOrTlsFreshnessBreach`) at `TLS TTL < 7 d` OR `backup age > 1 h` OR failed monthly restore/Tombstone drill -> renew ACME / retry off-host backup immediately. |

---

## 3. Golden SLO Metrics & `P0` / `P1` / `P2` Alertmanager Response Playbooks

### 3.1 `relay-server` Loopback / Internal `ops_net` `/metrics` Inventory (Zero PII, Static Labels Only)

Served strictly on loopback or Managed internal `ops_net` (`PCA_METRICS_BIND_ADDR=172.28.0.10:9090`, `PCA_METRICS_ALLOW_PRIVATE_BIND=true`, scraped by [`infra/compose/prometheus.yml`](../../infra/compose/prometheus.yml) with Prometheus UI bound strictly to host loopback **`http://127.0.0.1:9091`**; blocked externally with `404` by Caddy; `text/plain; version=0.0.4; charset=utf-8`):

| Metric Name | Type | Labels (Strictly `&'static str` — `0` Dynamic User/IP/Pubkey Labels) | Committed Rule in [`infra/compose/alerts/slo_rules.yml`](../../infra/compose/alerts/slo_rules.yml) |
|---|---|---|---|
| `pca_telemetry_redaction_halt` | `gauge` (`0\|1`) | *(none)* | **`TelemetryRedactionHaltActive`** (`P0`, `== 1`, `for: 0m`) — bound directly to [`RedactionGate::is_redaction_halt_tripped()`](../../crates/core-redaction/src/lib.rs#L716) |
| `up{job="relay-server"}` | `gauge` (`0\|1`) | Prometheus scrape metadata | **`RelayDown`** (`P0`, `== 0`, `for: 1m`) |
| `pca_errors_total` | `counter` | `module_boundary`, `error_code` | **`RelayErrorRateHigh`** (`P1`, `sum(rate(pca_errors_total[5m])) * 60 > 50`, `for: 5m`) |
| `pca_ws_active_connections` | `gauge` | *(none)* | **`WsConnectionSaturation`** (`P1`, `> 450`, `for: 2m`, BYOR `500`-socket ceiling) |
| `pca_ws_unauth_connections` | `gauge` | *(none)* | Triage signal for pre-`NIP-42` slowloris / handshake floods (`pre_auth_timeout_secs = 15s`) |
| `pca_ws_active_subscriptions` | `gauge` | *(none)* | Triage signal for `REQ` subscription saturation (cap **`20`/connection**, up to **`5` sockets/pubkey** = `100` max/pubkey) |
| `pca_pos_display_active_sessions` | `gauge` | *(none)* | Active volatile RAM 2nd-screen Merchant POS display sessions (`FF_POS_DISPLAY_ENABLED`) |
| `pca_feature_flag_enabled` | `gauge` (`0\|1`) | `flag` *(all 9 `FF_*` names)* | **`BlossomUploadsKillSwitchActive`** (`P1`, `FF_BLOSSOM_UPLOADS_ENABLED == 0`, `for: 1m`) & **`StrictQuarantineEngaged`** (`P1`, `FF_INT06_STRICT_QUARANTINE == 1`, `for: 1m`); all 7 other `FF_*` flags queryable at `http://127.0.0.1:9091` |
| `pca_build_info` | `gauge` (`1`) | `db_backend` (`sqlite\|postgres`) | Static persistence backend metadata (`0` DB URLs or secrets) |

### 3.2 `P0` / `P1` / `P2` Incident Response Playbooks ([`infra/compose/alerts/slo_rules.yml`](../../infra/compose/alerts/slo_rules.yml))

#### Playbook 1 (`P0` — Immediate): `TelemetryRedactionHaltActive` (`pca_telemetry_redaction_halt == 1`, `for: 0m`)
- **Committed Rule (`slo_rules.yml:8-20`):** `expr: pca_telemetry_redaction_halt == 1`, `for: 0m`, `severity: P0`, `pillar: R3.3`, `component: telemetry-redaction`.
- **What Happened:** Pillar R3.3 [`RedactionGate`](../../crates/core-redaction/src/lib.rs#L598) intercepted a 16-class secret/PII deny-list pattern (`TELEMETRY_REDACTION_BREACH`), scrubbed the payload to `<REDACTED_R3_3>`, latched `halted = true`, halted subsequent telemetry egress, and flipped internal `/readyz` to `503` (`{"status":"not_ready","redaction_halt":true,...}`).
- **Step-by-Step Containment & Verified Reset Procedure:**
  1. **Immediate Escalation & R3 Freeze (`<= 5 min`):** Acknowledge `P0` page. Immediately page **`security-auditor`**, **Human Operator**, and **`bugfix-triage`**. **Immediately suspend** all autonomous R3 bug-fix triage ingestion (`PHASE_5_EXECUTION_PLAN.md` §5.5 #4).
  2. **Zero-Leak Triage:** Inspect **only** structured metadata (`trace_id`, `module_boundary`, `error_code`, `build_commit_sha`) in `VictoriaLogs` (`:9428` inside internal `ops_net`) or BYOR `journald`. **NEVER copy unverified raw log lines into chat, tickets, or AI agent contexts!**
  3. **Verify Stage-2 Containment ([`otel-collector.yaml`](../../infra/compose/otel-collector.yaml)):** Query `VictoriaLogs` / `otel-collector` (`transform/r3_redaction`) / `journald` across `[T0 - 5m, T0 + 5m]` to verify **`0` unredacted deny-list bytes** persisted to durable storage. If ANY raw credential/token/PII bypassed Stage 2, purge the affected log segment immediately and rotate the exposed credential per [`PHASE_2_INTEGRATION_OPS_AND_SLAS.md`](PHASE_2_INTEGRATION_OPS_AND_SLAS.md) §3.1.
  4. **Remediate or Roll Back:**
     - *Production / Unintended Breach:* Identify the offending emitter from `module_boundary` + `build_commit_sha`. If introduced by a recent deploy, execute the `< 60 s` `@sha256:` rollback (§5) to the prior clean digest immediately; otherwise land a Tier-1/Tier-2 fix verified by the Stage 4 16-class R3.3 redaction fuzz test (`just verify-r3-gate`).
     - *Intentional Staging Decoy Drill (`GC5-06`):* Confirm `trace_id` matches the scheduled synthetic decoy injection and `0` decoy bytes reached `VictoriaLogs` / `journald`.
  5. **Verified Reset (Zero Unauthenticated Reset Backdoor):** Restart `relay-server` onto the verified `@sha256:` image (`docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" up -d --no-deps --force-recreate relay-server`), clearing the latched in-memory `AtomicBool` strictly via clean process restart. Verify:
     - Prometheus query at loopback `http://127.0.0.1:9091/api/v1/query?query=pca_telemetry_redaction_halt` returns `0` (or loopback `/metrics` shows `pca_telemetry_redaction_halt 0`).
     - `docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" exec -T relay-server /relay-server --healthcheck` exits `0` (`GET /readyz == 200`, `"redaction_halt": false`).
  6. **Post-Incident Gate:** Record root cause & zero-leak proof; R3 triage remains suspended until explicit **`security-auditor` + Human Operator** re-authorization.

#### Playbook 2 (`P0` — Immediate): `FailClosedSecurityLeak` (Probe #1 `NEG-02` / Probe #3 Class B-1 / Probe #4 Blind Push)
- **Trigger:** Unauthenticated `REQ` leaks `> 0` events, unauthenticated Class B-1 `GET` returns `200`, or Blind Push payload contains `> 3` keys or sensitive content.
- **Response:**
  1. **Isolate Immediately (`< 30 s`):** For Blind Push leak, immediately set `FF_PUSH_BRIDGE_ENABLED=false`. For `NEG-02` or Class B-1 leak, stop Caddy routing to the affected tenant/origin (`docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" stop caddy` on single-tenant BYOR or isolate tenant route on Managed).
  2. **Preserve Forensic Evidence:** Record active container image `@sha256:` digests, non-secret flag state, and timestamp without dumping member PII.
  3. **Roll Back (`< 60 s`):** Execute §5 single-action rollback to last known-good `@sha256:` digest, run all 5 post-rollback probes (`NEG-02 == 0` leaks with `auth-required: RELAY_AUTH_CHALLENGE_FAILED`, Class B-1 `401` with `{"error":"RELAY_AUTH_CHALLENGE_FAILED"}` and `0` media payload bytes), and page **`security-auditor` + Human Operator** before restoring external traffic.

#### Playbook 3 (`P0`): `RelayDown` (`up{job="relay-server"} == 0`, `for: 1m`)
- **Committed Rule (`slo_rules.yml:22-33`):** `expr: up{job="relay-server"} == 0`, `for: 1m`, `severity: P0`, `component: relay-server` (or container `/relay-server --healthcheck` / `/readyz` returning `503`).
- **Response:**
  1. Inspect container status and bounded redacted logs (always pass `--env-file` so required `${VAR:?}` checks never fail):
     ```bash
     docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml ps
     docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml logs --tail=100 relay-server
     ```
  2. Classify root cause quickly:
     - **`RELAY_FAIL_CLOSED_MISCONFIGURED`:** Misconfigured `.env` / invalid `FF_*` / missing 7-point invariant -> revert `.env` change or pin previous digest; never weaken fail-closed flags!
     - **Exit `137` (OOM Kill):** Check `dmesg -T | grep -i oom` and `docker stats --no-stream`; confirm `--profile scan-4gb` (`clamav`) was NOT enabled on a `1–2 GB` node!
     - **`"redaction_halt": true` in `/readyz`:** Follow **Playbook 1 (`P0`)** immediately.
     - **DB Lock / Disk Full:** Check Docker volume disk usage (`docker system df -v` and `df -h /var/lib/docker/volumes` on the host mount backing named volume `relay_data`); if `>= 95%` disk, confirm `FF_BLOSSOM_UPLOADS_ENABLED=false` latched, prune old logs/orphan blobs, never delete active data.
  3. If outage started within `30 min` of a release promotion, execute **§5 `< 60 s` Single-Action Rollback immediately** rather than live-debugging in production.

#### Playbook 4 (`P1` — `5m` Window): `RelayErrorRateHigh` (`sum(rate(pca_errors_total[5m])) * 60 > 50`, `for: 5m`)
- **Committed Rule (`slo_rules.yml:38-49`):** `expr: sum(rate(pca_errors_total[5m])) * 60 > 50`, `for: 5m`, `severity: P1`, `component: relay-server`.
- **Response:**
  1. Group `pca_errors_total` by static `module_boundary` and `error_code` in Prometheus (`http://127.0.0.1:9091`):
     - **`RELAY_AUTH_CHALLENGE_FAILED`:** Check host clock sync (`timedatectl status`) against `NIP42_MAX_SKEW_SECONDS = 300` first before diagnosing a credential-stuffing attack; verify `PCA_CANONICAL_WSS_URL` matches client relay URL.
     - **`RELAY_RATE_LIMITED`:** Check mobile CGNAT burst (`100` WS/IP cap) vs single-pubkey flood (`5` WS/pubkey); verify legitimate neighbors are unaffected.
     - **`MODERATION_SCAN_UNAVAILABLE`:** Confirm `FF_INT06_STRICT_QUARANTINE=true` engaged automatically holding all new Class A & Class B-1 uploads; inspect `clamd`/scan-worker health; **never** fail open.
     - **`BLOSSOM_QUOTA_EXCEEDED` / storage errors:** Inspect disk `%` and trigger Orphan GC if `> 80%`.
  2. If error spike correlates with a new release digest, halt canary promotion and execute §5 rollback.

#### Playbook 5 (`P1` — `2m` Window): `WsConnectionSaturation` (`pca_ws_active_connections > 450`, `for: 2m`)
- **Committed Rule (`slo_rules.yml:51-61`):** `expr: pca_ws_active_connections > 450`, `for: 2m`, `severity: P1`, `component: relay-server` (`>= 90%` of BYOR `500`-socket floor).
- **Response:**
  1. Compare `pca_ws_unauth_connections` vs `pca_ws_active_connections` and `pca_ws_active_subscriptions`:
     - **High `unauth_connections`:** Pre-AUTH handshake flood / slowloris -> verify Caddy TLS/connection timeouts and `pre_auth_timeout_secs = 15s` are actively reaping stale handshakes; check `docker stats` RAM headroom.
     - **High `active_connections` (legitimate community surge):** Confirm RSS stays well below `512 MiB` BYOR cap (`1024 MiB` Managed) and `REQ -> EOSE p95 <= 300 ms`. If RAM pressure rises, temporarily trip non-core kill switches (`FF_POS_DISPLAY_ENABLED=false` or `FF_MERCHANT_DISCOUNT_PUBLISH=false` only if under spam attack) while preserving core Townsquare, Classroom, and Wallet continuity.

#### Playbook 6 (`P1` — `1m` Window): Kill-Switch Active Alerts (`BlossomUploadsKillSwitchActive` & `StrictQuarantineEngaged` + Remaining `FF_*`)
- **Committed Rules (`slo_rules.yml:63-87`):**
  - **`BlossomUploadsKillSwitchActive`** (`P1`, `for: 1m`): `pca_feature_flag_enabled{flag="FF_BLOSSOM_UPLOADS_ENABLED"} == 0` (disk `>= 95%` or manual read-only freeze).
  - **`StrictQuarantineEngaged`** (`P1`, `for: 1m`): `pca_feature_flag_enabled{flag="FF_INT06_STRICT_QUARANTINE"} == 1` (`MODERATION_SCAN_UNAVAILABLE` or safety incident holding all new Class A & Class B-1 uploads in `QUARANTINED`).
  - **Other 7 `FF_*` Kill Switches:** Exported via `pca_feature_flag_enabled{flag="<FF_NAME>"}` (`P2` operator monitoring when non-default `> 15 min` so emergency toggles are never forgotten).
- **Response:** Confirm an active incident ticket owns the switch; once root cause is verified cleared, run the flag's exact **Safe Recovery Verification** in §4 before restoring default state.

#### Playbook 7: Summary Escalation Matrix for Remaining Phase 2 §5.3 Signals

| Alert Signal | Warning (`P2`) | Critical (`P1` / `P0`) | First Response & Escalation |
|---|---|---|---|
| **Blossom Disk Saturation (`INT-03`)** | Disk `> 80%` | **`P1`** `> 90%` / **`P0`** `>= 95%` | At `> 80%`: run Orphan GC + notify Community `owner`. At `>= 95%`: auto-trip `FF_BLOSSOM_UPLOADS_ENABLED=false` (read-only freeze, `0` data loss); expand disk before re-enabling. |
| **`INT-06` Scanner Backlog / CSAM SLA Risk** | Scan `p95 > 60s` or `1` retry wave | **`P1`** lag `> 5m` or DLQ `> 0` / **`P0`** CSAM hide `> 5m` or purge `> 18h` | Engage `FF_INT06_STRICT_QUARANTINE=true` (all new Class A & B-1 held fail-safe). Page **Human Operator / Safety Officer** immediately on `P0`. |
| **Fiat Rate Staleness / Divergence (`INT-04c`)** | `age > 45m` or `1` source down | **`P1`** `age > 2h` (`7,200 s`) or `> 5%` divergence `>= 15m` | Hold known-good median; engage `FF_FIAT_RATE_SECONDARY_ONLY=true`; clients auto-show amber warning (`> 60m`) and sats-only (`> 24h`). |
| **Spark L2 / SSP or LNURL Degraded (`INT-04`)** | `p95 > 5s` or `err > 2%` (`5m`) | **`P1`** `err >= 5%` (`5m`) or `p95 > 8s` or recovery-bundle fail `> 5%` | Wallet CB opens cleanly; sends stay `pending-verification` (`0` blind retries); escalate to **Human Operator** if Spark outage `> 15m`. |
| **Steward Bulk Moderation Burst** | `>= 5` bans/deletes in `10m` | **`P1`** `>= 10` bans/deletes by `1` actor in `10m` | Rate-limit pause actor + inspect SHA-256 `moderation_audit_log`; notify Community `owner` & Board (`SEC-P1-008`). |
| **Backup or TLS Freshness Breach** | Backup `> 30m` or TLS `< 21d` | **`P1`** Backup `> 1h` or TLS `< 7d` or failed restore drill | Retry off-host backup / Caddy ACME check immediately to protect `RPO <= 15m` / `RTO <= 4h`. |

---

## 4. Runtime `FF_*` Emergency Kill-Switch Matrix (All 9 Flags)

> [!IMPORTANT]
> **Non-Negotiable Wallet & Offline Classroom Invariant (`PHASE_2_INTEGRATION_OPS_AND_SLAS.md` §1.4):**
> Tripping **ANY** kill switch below MUST preserve 100% local non-custodial Bitcoin wallet access (seed backup, balance view, unilateral recovery export) and 100% offline downloaded Classroom audio/PDF playback.

### 4.1 Complete 9-Flag Emergency Kill-Switch Matrix

| # | Flag Name *(Default -> Tripped)* | Controlled Surface & Metric | Exact Trigger Condition (Auto CB / Manual) | Blast Radius & Degraded UX Behavior | Authorized Actor | Safe Recovery Verification Before Restoring Default |
|---|---|---|---|---|---|---|
| **1** | **`FF_BLOSSOM_UPLOADS_ENABLED`**<br>*(Default `true` -> Trip `false`)* | `INT-03a` `PUT /blossom/upload`<br>`pca_feature_flag_enabled{flag="FF_BLOSSOM_UPLOADS_ENABLED"}` | Auto-latch at **`>= 95%` disk**; manual on storage outage or upload flood/abuse wave. | Switches Blossom to **read-only** (`PUT /blossom/upload` returns `503` preserving client drafts). Existing media, text feeds, Wallet/POS, and Classroom playback stay `200`. | Auto CB (`>= 95%` disk) / Managed Ops / BYOR Owner | Confirm disk `< 80%` (after Orphan GC or volume resize), `blossom_blobs` writable, `/readyz == 200`, and synthetic authenticated upload + delete passes. |
| **2** | **`FF_INT06_STRICT_QUARANTINE`**<br>*(Default `false` -> Trip `true`)* | `INT-06` Class A & Class B-1 upload scan gate<br>`pca_feature_flag_enabled{flag="FF_INT06_STRICT_QUARANTINE"}` | Auto-latch on **`MODERATION_SCAN_UNAVAILABLE`** (`>= 20%` errors over `>= 10` scans in `5m`); manual on scanner CVE/outage or safety incident. | Persists **ALL** new Class A and Class B-1 uploads (every role — never failing open for established members!) with `scan_status='QUARANTINED'` (never serves `200` until verified `CLEAN`). Existing `CLEAN` blobs & text feeds unaffected. | Auto CB / Safety Ops / `security-auditor` / Human | Confirm `clamd` + PDQ HMA healthy (`EICAR` test hit `<= 60s`, DLQ `== 0`), drain quarantined queue through scanner cleanly, then restore `false`. |
| **3** | **`FF_POS_DISPLAY_ENABLED`**<br>*(Default `true` -> Trip `false`)* | 2nd-screen Merchant POS `/api/v1/pos-display/**`<br>`pca_feature_flag_enabled{flag="FF_POS_DISPLAY_ENABLED"}` | Manual on POS display session flood, unexpected polling load, or display-route defect. | `/api/v1/pos-display/**` returns `503` cleanly (`pca_pos_display_active_sessions` drains to `0`). Core Merchant Wallet, direct `BOLT11`/Spark QR checkout, and `cashier_pos` checkout stay `100%` operational. | Managed Ops / BYOR Owner | Verify defect patched or load cleared, restore `true`, confirm synthetic POS session create -> poll -> settle -> delete returns `200` with `0` leaked `pos_` tokens in logs. |
| **4** | **`FF_MERCHANT_DISCOUNT_PUBLISH`**<br>*(Default `true` -> Trip `false`)* | `INT-05a` / `FR-005` new `verified_merchant_discount` writes<br>`pca_feature_flag_enabled{flag="FF_MERCHANT_DISCOUNT_PUBLISH"}` | Manual on coordinated merchant promo spam or compromised `shop_manager` wave. | Rejects **new** `verified_merchant_discount` publishes cleanly. Existing Marketplace listings, active deals, and POS checkout remain `100%` unaffected. | Community Owner / Board / Managed Ops | Confirm offending merchant/delegation revoked (`NIP-43`/`MERCHANT_DELEGATION_REVOKED`) & A5 caps (`3` active / `1` promo per `24h`) verified; restore `true` and test single authorized publish. |
| **5** | **`FF_PUSH_BRIDGE_ENABLED`**<br>*(Default `true` -> Trip `false`)* | `INT-02` Blind Push Bridge (`nostr-listener`)<br>`pca_feature_flag_enabled{flag="FF_PUSH_BRIDGE_ENABLED"}` | **Immediate `P0`** on Probe #4 schema content leak; `P1` on sustained upstream `5xx > 15%` or queue `> 5,000` (`5m`). | Disables outbound wakeup dispatches cleanly. **`100%` core app parity** on foreground open; settings surface non-blocking `"Background alerts temporarily paused"`. | Managed Ops / BYOR Owner / `security-auditor` | Confirm Probe #4 synthetic wakeup passes strictly 3-field allowlist (`0` content leaks), `<= 5s` latency, and SSRF guard (`NEG-12`) green before restoring `true`. |
| **6** | **`FF_CLASSROOM_FEDERATED_SYNC`**<br>*(Default `true` -> Trip `false`)* | `INT-03b` / `INT-05c` upstream canonical Classroom pull-mirroring<br>`pca_feature_flag_enabled{flag="FF_CLASSROOM_FEDERATED_SYNC"}` | Manual if a canonical Educator `npub` key is suspected compromised or upstream canonical relay serves malformed/abusive content. | Freezes upstream Classroom event & `BUD-04` blob mirroring immediately. All previously mirrored lessons, local community lessons, and offline learner downloads remain `100%` live. | Community Board / Managed Ops / Human | Verify compromised Educator `npub` removed from Board Trusted Allowlist (and any bad blobs purged via `BUD-09` + Tombstone Ledger); restore `true` and verify next `15m` poll passes Schnorr + `SHA-256` checks. |
| **7** | **`FF_MANAGED_TENANT_PROVISIONING`**<br>*(Default `false` BYOR / `true` Managed -> Trip `false`)* | `INT-08` self-service Managed Relay-in-a-Box tenant creation<br>`pca_feature_flag_enabled{flag="FF_MANAGED_TENANT_PROVISIONING"}` | Auto-latch on `3` consecutive provisioning failures; manual during control-plane maintenance, signup abuse, or capacity ceiling. | Pauses new Managed tenant signups (`503` directing founders to retry shortly or self-host BYOR). **All existing communities run `100%` undisturbed.** | Auto CB / Managed Ops / Human | Verify control-plane DB, DNS/ACME hook, and pre-traffic `NEG-02` smoke runner pass on a synthetic test tenant (cleaned up cleanly), then restore `true` on Managed only. |
| **8** | **`FF_PUBLIC_NOSTR_SCOPE_ENABLED`**<br>*(Default `true` -> Trip `false`)* | `INT-05b` Public International Nostr Relay Pool tab<br>`pca_feature_flag_enabled{flag="FF_PUBLIC_NOSTR_SCOPE_ENABLED"}` | Emergency manual trip only during severe global public-relay DoS/spam attack or scope-firewall emergency. | Disables International tab connections cleanly (`connectivity-state="degraded"` on International tab only). Local Closed Community Relay, Wallet, POS, Marketplace & Classroom remain `100%` unaffected. | **Human Operator** *(emergency)* | Verify scope firewall (`NEG-01` / `RELAY_SCOPE_LEAK_BLOCKED`) green and upstream public pool stable; restore `true` and confirm `0` local `NIP-70`/`h`-tag leakage. |
| **9** | **`FF_FIAT_RATE_SECONDARY_ONLY`**<br>*(Default `false` -> Trip `true`)* | `INT-04c` Fiat Exchange-Rate Aggregator primary source bypass<br>`pca_feature_flag_enabled{flag="FF_FIAT_RATE_SECONDARY_ONLY"}` | Auto-latch on `3` consecutive primary source failures OR `> 5%` cross-source divergence sustained `>= 15m` (`EXCHANGE_RATE_DIVERGENCE_GUARD`). | Bypasses degraded/divergent primary rate feed and serves verified secondary source(s). Zero disruption to sats settlement; stale client guard (`> 60m` amber, `> 24h` sats-only) stays active. | Auto CB / Managed Ops | Confirm primary source (`Yadio.io` / `CoinGecko`) returns fresh quotes across all 6 currencies within `<= 5%` median divergence for `>= 3` consecutive `5m` polls (Probe #5 green), then restore `false`. |

### 4.2 Safe Operator Kill-Switch Toggle Procedure
All `FF_*` variables are parsed strictly as `"true"` or `"false"` (`parse_strict_bool` — any typo fails closed pre-bind):
```bash
# 1. Update target FF_* value in host .env (e.g., /etc/pca/.env.byor or .env.managed)
# 2. Apply single-service reload (preserves DB/Caddy; zero dropped SQLite/Postgres data):
docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml \
  up -d --no-deps --force-recreate relay-server

# 3. Verify readiness & exact metric flip immediately:
docker compose --env-file /etc/pca/.env.byor -f infra/compose/docker-compose.byor.yml \
  exec -T relay-server /relay-server --healthcheck
# On Managed profile (Prometheus loopback UI 127.0.0.1:9091):
curl -sfS "http://127.0.0.1:9091/api/v1/query?query=pca_feature_flag_enabled"
```

---

## 5. Timed `< 60 s` Single-Action `@sha256:` Image Digest Rollback Drill (`R3.6`)

### 5.1 Expand-and-Contract `N-1` Schema Compatibility Rule (Zero Destructive `migrate down` in Production)

Every migration under `migrations/relay_sqlite/` and `migrations/relay_postgres/` strictly obeys **Expand-and-Contract** discipline ([`DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](DEPLOYMENT_AND_ROLLBACK_BASELINE.md) §3):
- **Expand (Release `N`):** Only backward-compatible additive changes (new tables, nullable columns, additive indexes — e.g. `0002_handles_profiles_and_zaps.sql`). Binary **`N-1`** MUST run cleanly against schema **`N`** with zero errors and zero data loss.
- **Contract (Release `N+1`+):** Destructive `DROP COLUMN`/`DROP TABLE` changes are permitted ONLY in a later release after `N` has soaked stably in production.
- **Hard Production Safety Rule (`50-code-review-and-deploy.md` #5):** **Routine `< 60 s` rollback NEVER runs `migrate down`!** Executing any `.down.sql` script in production is **strictly forbidden** unless (1) an additive migration itself caused a verified DB-layer defect, (2) the exact `.down.sql` script is tested on an isolated staging copy of the live snapshot first, AND (3) **explicit Human Operator approval** is recorded.

### 5.2 Exact Single-Action `< 60 s` Rollback Command Sequence

**Pre-Upgrade Prerequisite:** Before promoting release `N` (`@sha256:<NEW>`), record the verified previous digest `N-1` (`@sha256:<PREV>`) in `/etc/pca/.env.rollback` (`chmod 600`, strictly `KEY=VALUE` data — **never** executed by a shell!) AND verify the `N-1` image remains cached locally (`docker image inspect "<REGISTRY>/pca-relay-server@sha256:<PREV>"`) so rollback incurs `0 s` registry pull delay. Because `relay-server` handles **`SIGTERM`** (and `SIGINT`) gracefully—draining active sockets and cleanly checkpointing/closing the SQLite WAL pool before exit—container swap avoids Docker's `10 s` `SIGKILL` stall and completes well inside the `< 15 s` swap target (`< 60 s` total SLA).

#### Linux / macOS (`sh` — Target `< 15 s` Container Swap + `<= 30 s` Verification `< 60 s` Total)
```bash
#!/usr/bin/env sh
# Single-Action R3.6 Rollback: re-pins active manifest from @sha256:<NEW> -> @sha256:<PREV>
# Uses Compose v2 data-only multi-env (`--env-file` layering) — NEVER shell-sources `.env` files!
set -eu

ENV_FILE="${1:-/etc/pca/.env.byor}"
COMPOSE_FILE="${2:-infra/compose/docker-compose.byor.yml}"
ROLLBACK_FILE="${3:-/etc/pca/.env.rollback}"   # contains PCA_RELAY_IMAGE=<IMG>@sha256:<PREV>

T0="$(date -u +%s)"
echo "[R3.6 ROLLBACK] Triggered at UTC epoch T0=${T0}"

# 1. Single declarative digest re-pin + graceful SIGTERM recreate (keeps DB & expand schema N intact!)
docker compose --env-file "${ENV_FILE}" --env-file "${ROLLBACK_FILE}" \
  -f "${COMPOSE_FILE}" up -d --no-deps --force-recreate relay-server

# 2. Poll internal /readyz until HTTP 200 (hard 45s budget leaving headroom under 60s SLA)
i=0
while [ "${i}" -lt 45 ]; do
  if docker compose --env-file "${ENV_FILE}" --env-file "${ROLLBACK_FILE}" \
    -f "${COMPOSE_FILE}" exec -T relay-server /relay-server --healthcheck >/dev/null 2>&1; then
    T1="$(date -u +%s)"
    ELAPSED="$((T1 - T0))"
    echo "[R3.6 ROLLBACK] /readyz == 200 at T1=${T1} (elapsed: ${ELAPSED}s, SLA: <60s)"
    test "${ELAPSED}" -lt 60
    exit 0
  fi
  i=$((i + 1))
  sleep 1
done

echo "FATAL: Rollback readiness probe did not return 200 within 45s!" >&2
exit 1
```

#### Windows PowerShell 5.1 (Local Docker Desktop Staging Drill Equivalent)
```powershell
$T0 = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
Write-Host "[R3.6 ROLLBACK] Triggered at UTC epoch T0=$T0"

# Re-pin PCA_RELAY_IMAGE via Compose v2 data-only multi-env (contains @sha256:<PREV>)
docker compose --env-file infra\compose\.env.byor.local `
  --env-file infra\compose\.env.rollback.local `
  -f infra\compose\docker-compose.byor.yml `
  up -d --no-deps --force-recreate relay-server
if ($LASTEXITCODE -ne 0) { throw "FATAL: compose rollback recreate failed" }

$ready = $false
for ($i = 0; $i -lt 45; $i++) {
  docker compose --env-file infra\compose\.env.byor.local `
    --env-file infra\compose\.env.rollback.local `
    -f infra\compose\docker-compose.byor.yml `
    exec -T relay-server /relay-server --healthcheck *> $null
  if ($LASTEXITCODE -eq 0) {
    $T1 = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $elapsed = $T1 - $T0
    Write-Host "[R3.6 ROLLBACK] /readyz == 200 at T1=$T1 (elapsed: ${elapsed}s, SLA: <60s)"
    if ($elapsed -ge 60) { throw "FATAL: Rollback exceeded 60s SLA (${elapsed}s)" }
    $ready = $true
    break
  }
  Start-Sleep -Seconds 1
}
if (-not $ready) { throw "FATAL: Rollback /readyz failed to recover within 45s" }
```

### 5.3 Mandatory Post-Rollback Verification Gate (`<= 30 s`, All 5 Checks Required)

Immediately after `/readyz` returns `200`, execute **all 5** verification assertions before declaring rollback complete:

1. **Readiness, Digest & Zero Redaction Halt:**
   ```bash
   ENV_FILE="${ENV_FILE:-/etc/pca/.env.byor}"
   ROLLBACK_FILE="${ROLLBACK_FILE:-/etc/pca/.env.rollback}"
   COMPOSE_FILE="${COMPOSE_FILE:-infra/compose/docker-compose.byor.yml}"

   # Confirm running container image matches exact @sha256:<PREV> digest
   docker inspect "$(docker compose --env-file "${ENV_FILE}" --env-file "${ROLLBACK_FILE}" -f "${COMPOSE_FILE}" ps -q relay-server)" \
     --format '{{.Image}} {{.Config.Image}}'
   # Confirm internal /readyz == 200 (redaction_halt=false) via native --healthcheck flag
   docker compose --env-file "${ENV_FILE}" --env-file "${ROLLBACK_FILE}" \
     -f "${COMPOSE_FILE}" exec -T relay-server /relay-server --healthcheck
   # On Managed profile (Prometheus loopback UI at 127.0.0.1:9091):
   curl -sfS "http://127.0.0.1:9091/api/v1/query?query=pca_telemetry_redaction_halt" | grep '"0"'
   ```
2. **External Exposure Block Intact:**
   ```bash
   # Production/VPS: RELAY_ORIGIN="https://relay.<domain>" | Local Docker Desktop: RELAY_ORIGIN="http://127.0.0.1:8080"
   RELAY_ORIGIN="${RELAY_ORIGIN:-https://relay.<domain>}"
   for path in /metrics /readyz /healthz /health/ready /blossom/upload; do
     test "$(curl -s -o /dev/null -w '%{http_code}' "${RELAY_ORIGIN}${path}")" = "404"
   done
   ```
3. **`NEG-02` Fail-Closed Unauthenticated `REQ` Probe (`0` Leaks):**
   ```bash
   # Production/VPS: RELAY_WS="wss://relay.<domain>/ws" | Local Docker Desktop: RELAY_WS="ws://127.0.0.1:8080/ws"
   # Expected (ws_transport/mod.rs):
   #   - Unauthenticated REQ -> ["CLOSED","probe-neg02","auth-required: RELAY_AUTH_CHALLENGE_FAILED"] and STRICTLY 0 EVENT frames!
   #   - Non-member NIP-42 AUTH -> ["OK","<id>",false,"restricted: RELAY_MEMBERSHIP_DENIED"] + immediate socket close!
   RELAY_WS="${RELAY_WS:-wss://relay.<domain>/ws}" node -e '
     const ws = new WebSocket(process.env.RELAY_WS);
     let events = 0, closedAuthRequired = false;
     ws.onopen = () => ws.send(JSON.stringify(["REQ","probe-neg02",{"limit":5}]));
     ws.onmessage = (m) => {
       const f = JSON.parse(String(m.data));
       if (f[0] === "EVENT") events++;
       if (f[0] === "CLOSED" && String(f[2] || "").includes("auth-required:")) { closedAuthRequired = true; ws.close(); }
     };
     ws.onclose = () => {
       if (events === 0 && closedAuthRequired) { console.log("PASS: NEG-02 0 leaks"); process.exit(0); }
       console.error("FATAL: NEG-02 failed", { events, closedAuthRequired }); process.exit(1);
     };
     setTimeout(() => { console.error("FATAL: NEG-02 timeout"); process.exit(1); }, 8000);
   '
   ```
4. **Class B-1 Private Blossom Auth Gate (`401` + `{"error":"RELAY_AUTH_CHALLENGE_FAILED"}`, `0` Media Payload Bytes):**
   ```bash
   # Production/VPS: MEDIA_ORIGIN="https://media.<domain>" | Local Docker Desktop: MEDIA_ORIGIN="http://127.0.0.1:8081"
   # Note: Authenticated BUD-11 Blossom GET/DELETE MUST target /blossom/<sha256> (signed u-tag path bound in relay-server).
   # Unauthenticated GET MUST return HTTP 401 with JSON {"error":"RELAY_AUTH_CHALLENGE_FAILED"} and 0 media payload bytes
   # (do NOT assert Content-Length: 0 — the JSON error envelope is ~41 bytes!).
   MEDIA_ORIGIN="${MEDIA_ORIGIN:-https://media.<domain>}"
   resp="$(curl -sS -w '\n%{http_code}' "${MEDIA_ORIGIN}/blossom/<SYNTHETIC_CLASS_B1_SHA256>")"
   code="$(printf '%s\n' "${resp}" | tail -n 1)"
   body="$(printf '%s\n' "${resp}" | sed '$d')"
   test "${code}" = "401"
   printf '%s' "${body}" | grep -Fq '"error":"RELAY_AUTH_CHALLENGE_FAILED"'
   ```
5. **Tombstone Ledger Non-Resurrection (`0` Resurrections — Audited Directly on Docker Named Volume `relay_data`):**
   ```bash
   # SQLite BYOR (operates strictly on the running container's Docker named volume `relay_data` via an
   # ephemeral hardened sqlite3 container — NEVER run host `sqlite3 /var/lib/pca/relay.db`, which does not
   # exist on the host and silently creates an empty false-pass DB! On Managed PostgreSQL 16+ in Slice 5.2+,
   # run the identical SQL assertions via `docker compose --env-file ... exec -T postgres psql`.)
   ENV_FILE="${ENV_FILE:-/etc/pca/.env.byor}"
   ROLLBACK_FILE="${ROLLBACK_FILE:-/etc/pca/.env.rollback}"
   COMPOSE_FILE="${COMPOSE_FILE:-infra/compose/docker-compose.byor.yml}"
   SQLITE_IMAGE="${PCA_SQLITE_IMAGE:-keinos/sqlite3:3.49.1}"  # Pin @sha256: in Staging/Prod

   RELAY_CID="$(docker compose --env-file "${ENV_FILE}" --env-file "${ROLLBACK_FILE}" -f "${COMPOSE_FILE}" ps -q relay-server)"
   test -n "${RELAY_CID}"
   RELAY_VOL="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/pca"}}{{.Name}}{{end}}{{end}}' "${RELAY_CID}")"
   test -n "${RELAY_VOL}"

   # Note: `-readonly` forbids SQL writes and fails closed if `relay.db` is missing; mounting `${RELAY_VOL}:/var/lib/pca`
   # as uid 65534:65534 coordinates live SQLite WAL `-shm` read-marks safely (for offline/quiesced snapshots, mount `:ro`).
   resurrected_events="$(docker run --rm --network=none --read-only --cap-drop=ALL \
     --security-opt no-new-privileges:true --user 65534:65534 \
     -v "${RELAY_VOL}:/var/lib/pca" "${SQLITE_IMAGE}" -readonly -cmd ".timeout 5000" /var/lib/pca/relay.db \
     "SELECT COUNT(*) FROM nostr_events WHERE lower(id) IN (SELECT lower(artifact_id) FROM backup_tombstone_ledger WHERE artifact_type='event');")"
   resurrected_blobs="$(docker run --rm --network=none --read-only --cap-drop=ALL \
     --security-opt no-new-privileges:true --user 65534:65534 \
     -v "${RELAY_VOL}:/var/lib/pca" "${SQLITE_IMAGE}" -readonly -cmd ".timeout 5000" /var/lib/pca/relay.db \
     "SELECT COUNT(*) FROM blossom_blobs WHERE lower(sha256) IN (SELECT lower(artifact_id) FROM backup_tombstone_ledger WHERE artifact_type='blob') OR lower(sha256) IN (SELECT lower(sha256) FROM blossom_denylist);")"
   test "${resurrected_events}" = "0" && test "${resurrected_blobs}" = "0"
   echo "PASS: Tombstone non-resurrection verified on volume ${RELAY_VOL} (0 events, 0 blobs)"
   ```

### 5.4 Slice 5.4 Rollback & Staging Soak Evidence Log Template

Copy the template below into `docs/ops/PHASE_5_STAGING_SOAK_AND_ROLLBACK_EVIDENCE.md` during **Slice 5.4** (`GC5-07` & `GC5-08`) to record auditable, verifier-signed rollback evidence:

```markdown
## Timed Single-Action Rollback Drill Evidence (`R3.6` / `GC5-08`)

- **Drill Date (UTC):** `YYYY-MM-DDTHH:MM:SSZ`
- **Target Environment:** `<Local Docker Desktop Staging | BYOR Staging VPS | Managed Staging>`
- **Executing Operator:** `<Name / Role>`
- **Pre-Rollback Release `N` Image Digest:** `<registry>/pca-relay-server@sha256:<64_HEX_NEW>`
- **Rollback Target `N-1` Image Digest:** `<registry>/pca-relay-server@sha256:<64_HEX_PREV>`
- **Active Schema Version (Expand-Only Retained — `0` `migrate down` Executed):** `0002_handles_profiles_and_zaps.sql` (`SQLite WAL` / `PostgreSQL 16+`)
- **Rollback Trigger Timestamp (`T0` UTC):** `<epoch / ISO-8601>`
- **Readiness Restored Timestamp (`T1` UTC, `/readyz == 200`):** `<epoch / ISO-8601>`
- **Total Wall-Clock Recovery Time (`T1 - T0`):** `<SS> seconds` *(Pass Criterion: `< 60 s`)*

### Post-Rollback Verification Matrix (All 5 Mandatory)
| # | Verification Check | Observed Result | Verdict |
|---|---|---|---|
| 1 | Running container digest == `N-1`, `GET /readyz == 200`, `pca_telemetry_redaction_halt == 0` | `<observed>` | `PASS / FAIL` |
| 2 | External `https://relay.<host>/{metrics,readyz,healthz,blossom/upload}` == `404` | `<observed>` | `PASS / FAIL` |
| 3 | Synthetic `NEG-02`: unauth `REQ` -> `CLOSED auth-required: RELAY_AUTH_CHALLENGE_FAILED` (`0` events); non-member `AUTH` -> `OK false restricted: RELAY_MEMBERSHIP_DENIED` + immediate close | `<observed>` | `PASS / FAIL` |
| 4 | Synthetic Class B-1 unauth `GET /blossom/<sha256>` -> HTTP `401` `{"error":"RELAY_AUTH_CHALLENGE_FAILED"}` (`0` media payload bytes) | `<observed>` | `PASS / FAIL` |
| 5 | Tombstone Ledger check (`0` resurrected events, `0` resurrected/denylisted blobs) | `<observed>` | `PASS / FAIL` |

### Independent Verifier Sign-Off (`author != verifier`)
- **`deploy-ops` Execution Lead:** `<PASS / BLOCKED — date>`
- **`qa-strategist` Independent Verification:** `<PASS / BLOCKED — date>`
- **`security-auditor` Independent Verification:** `<PASS / BLOCKED — date>`
- **Human Operator (`GC5-08` / `GC5-10`):** `<APPROVED / BLOCKED — date>`
```
