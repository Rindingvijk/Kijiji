# ADR-0008: Pure MIT FOSS Governance, Self-Hosted Persistence Topologies, Sovereign Exit Reframing & Honest Release 1.1 Local AI Scope

- **Status:** `Accepted` *(Approved by Human Operator Ramon Korpel — 2027-01-01; pending independent verifier gate sign-off)*
- **Date:** `2027-01-01`
- **Authors:** `architect`
- **Reviewers:** `security-auditor`, `qa-strategist`, `deploy-ops`, `code-reviewer`, `design`
- **Phase:** `Phase 5 (Deployment & Operations Readiness — Pure-FOSS Grant-Readiness Governance Alignment)`
- **Supersedes (Partially):** [`ADR-0004`](ADR-0004-community-relay-and-blossom-stack.md) *(§1 & §4 commercial Path B Managed Relay-in-a-Box framing)* and [`ADR-0006`](ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) *(§1 #3, §2, §4.3 Optional Paid Managed Control Plane & Managed AI Proxy provisions)*

---

## 1. Context

`Project_Communty_App` (**Kijiji**, official neutral brand domain `getkijiji.com`, Android `org.kijiji.community`) was designed from Phase 0 as a non-custodial Bitcoin circular-economy platform serving grassroots communities globally without custodial or vendor lock-in. Early Phase 3 and `ADR-0006` architecture documents included exploratory provisions for a future commercial **Path B — Managed Relay-in-a-Box**, an **Optional Paid Kijiji Managed Control Plane**, **optional managed AI proxies**, and an unused server kill-switch (`FF_MANAGED_TENANT_PROVISIONING`).

Ahead of public open-source release and public-goods grant applications (`2027-01-01`), Human Operator **Ramon Korpel** explicitly confirmed that **Kijiji is and will remain a 100% free, MIT-licensed pure-FOSS protocol and application project** with `$0` platform fees, `$0` subscriptions, `$0` transaction fees, and zero Kijiji-operated paid/managed relay hosting or managed AI proxy business. At the same time, our audited dual-engine persistence architecture (`SQLite WAL` + `PostgreSQL 16.8 TLS` with Stage-2 OTel R3.3 redaction, VictoriaLogs, and Prometheus) and our 1-click `sovereign_export.rs` portability engine remain highly valuable for communities self-hosting on their own hardware or third-party Linux VPS providers.

This ADR formally locks four pure-FOSS grant-readiness governance decisions without rewriting historical `Accepted` ADR prose (`docs/workflow/COORDINATION_AND_GATES.md` §4.5) and without mutating `crates/core-types/src/models.rs` prematurely ahead of Release 1.1.

---

## 2. Decision Drivers

- **Open-Source Public-Goods & Grant Readiness:** Unambiguous root MIT `LICENSE`, `$0` platform/subscription/transaction fees, zero commercial open-core upsells, and zero vendor lock-in.
- **Self-Hosted Infrastructure Parity (`FR-009`, `INT-08`):** Retain both audited self-hosted deployment options — lightweight single-node SQLite WAL (`$0` on Umbrel/Start9/own hardware or `~$5/mo` paid directly by a community to any third-party Linux VPS provider) AND higher-capacity self-hosted PostgreSQL 16.8 TLS + Observability — while stripping commercial *"Managed SaaS"* framing and dead flags (`FF_MANAGED_TENANT_PROVISIONING`).
- **Radical Engineering Honesty (`SEC-EXP-03`, `DAG-02`):** Ensure all architecture records, docs-site pages, and website copy match verified repository reality verbatim — specifically acknowledging that Local AI (`FF_ADMIN_AI_INTEGRATIONS_ENABLED = false`) is `Planned · Release 1.1` and citing the exact 3 existing variants of `AiContextRef` in `crates/core-types/src/models.rs:737-751`.
- **Neutral Brand Separation & Security/R3 Readiness:** Maintain strict institutional separation between neutral **Kijiji** (`getkijiji.com`) and independent launch/field-testing partner ***The Sovereign Mother / Bitcoin Babies*** (*Bitcoin Babies · Kimbo, Ruiru*, Community #1), while preserving all `NEG-01`–`NEG-24` security invariants, Blast-Radius Tiers 1–3, and `100% --offline` R3 verification gates.

---

## 3. Options Considered

- **Option 1 — Retain Exploratory Managed SaaS / Open-Core Framing (`ADR-0004` / `ADR-0006` Status Quo):**
  - *Summary:* Keep *Path B Managed Relay-in-a-Box*, optional paid Managed Control Plane, optional managed AI proxies, and `FF_MANAGED_TENANT_PROVISIONING` across Compose files and docs.
  - *Pros:* Zero short-term doc/compose edits.
  - *Cons:* Directly contradicts pure-FOSS grant governance; advertises commercial tiers and managed hosting that Kijiji does not operate; retains unused dead feature-flag code surface; blurs protocol neutrality.
- **Option 2 — Drop PostgreSQL 16.8 & Observability Compose Support Completely (SQLite-Only):**
  - *Summary:* Delete the PostgreSQL 16.8 TLS + OTel/VictoriaLogs/Prometheus Compose topology entirely and support only SQLite WAL BYOR.
  - *Pros:* Minimal deployment surface.
  - *Cons:* Discards audited dual-engine `sqlx` parity (`migrations/relay_postgres/0001..0007`), removes the high-capacity self-hosting topology for larger communities (`> 5,000` members / regional hubs), and weakens Stage-2 OTel R3.3 redaction verification parity (`infra/compose/otel-collector.yaml`).
- **Option 3 — Pure MIT FOSS Governance + Dual Self-Hosted Topologies + Honest Release 1.1 Local AI Scope & Brand Separation *(Selected)*:**
  - *Summary:* Lock root MIT `LICENSE`, supersede commercial managed hosting/control-plane/AI-proxy provisions, reposition PostgreSQL + OTel/VictoriaLogs/Prometheus purely as a **Self-Hosted PostgreSQL 16.8 TLS + Observability Stack**, permanently remove unused `FF_MANAGED_TENANT_PROVISIONING`, reframe `1-Click Sovereign Exit` strictly around hardware-/VPS-migration & disaster recovery, specify honest opt-in Release 1.1 Local AI (`Ollama` / `llama.cpp`) + planned `AiContextRef::PublicTownsquarePost` without mutating `core-types` today, and lock strict brand separation between Kijiji and *The Sovereign Mother / Bitcoin Babies*.
  - *Pros:* 100% honest public-goods FOSS posture; preserves audited SQLite WAL + PostgreSQL 16+ parity and cryptographic exit portability; reduces dead feature-flag attack surface; keeps `core-types` untouched until Release 1.1 Tier-1 HITL implementation.
  - *Cons:* Requires synchronized cleanup across Compose filenames, `services/relay-server` flag definitions, docs-site, and website copy.

---

## 4. Decision

**Adopt Option 3 across four binding architectural and governance decisions (Human Operator Ramon Korpel HITL sign-off — `2027-01-01`).**

### 4.1 Decision 1 — Pure MIT FOSS & Permanent Removal of Paid Tiers / Managed Relay Hosting
1. **100% Pure MIT Open-Source Licensing:**
   - Kijiji is permanently 100% free, MIT-licensed open-source software with **`$0` platform fees, `$0` subscription fees, and `$0` transaction fees**.
   - A canonical root **`LICENSE`** file (MIT License, `Copyright (c) 2026-2027 Ramon Korpel / Kijiji Contributors`) is added to the repository root and classified as **Tier 1 (`HITL_REQUIRED`)** in [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md).
2. **Formal Partial Superseding of Commercial Managed Provisions:**
   - This ADR formally supersedes the commercial **Path B — Managed Relay-in-a-Box** provisions in [`ADR-0004`](ADR-0004-community-relay-and-blossom-stack.md) (§1, §4) and the **Optional Paid Kijiji Managed Control Plane** and **Optional Managed AI Proxy** provisions in [`ADR-0006`](ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) (§1 #3, §2, §4.3). Historical `Accepted` prose in `ADR-0004` and `ADR-0006` is preserved unaltered with explicit non-destructive cross-reference notes at their headers (`docs/workflow/COORDINATION_AND_GATES.md` §4.5).
3. **Dual Self-Hosted Persistence & Observability Topologies:**
   - **Topology A — Self-Hosted SQLite WAL (BYOR):** `infra/compose/docker-compose.byor.yml` + `.env.byor.example`. Lightweight single-node deployment running cleanly at **`$0`** on Umbrel, Start9, or community-owned hardware, or **`~$5/mo`** paid directly by the community to any third-party Linux VPS provider (never paid to Kijiji).
   - **Topology B — Self-Hosted PostgreSQL 16.8 TLS + Observability Stack:** Reposition `infra/compose/docker-compose.managed.yml` -> **`infra/compose/docker-compose.postgres-observability.yml`** and `infra/compose/.env.managed.example` -> **`infra/compose/.env.postgres-observability.example`** strictly as a self-hosted higher-capacity stack combining PostgreSQL 16.8 TLS (`migrations/relay_postgres/0001..0007`), Stage-2 OTel R3.3 redaction (`infra/compose/otel-collector.yaml`), VictoriaLogs (`30 d` retention), and Prometheus — operated strictly by the community or its chosen independent infrastructure operator.
4. **Permanent Removal of Unused `FF_MANAGED_TENANT_PROVISIONING`:**
   - Permanently remove unused `FF_MANAGED_TENANT_PROVISIONING` (`managed_tenant_provisioning`) from `services/relay-server/src/startup_preflight.rs`, `services/relay-server/src/ws_transport/mod.rs`, Compose manifests, and operational documentation.
   - Canonical server kill-switch counts update cleanly from **`14 -> 13`** total live server `FF_*` flags and **`9 -> 8`** core `RelayFeatureFlagsConfig` flags (`blossom_uploads_enabled`, `int06_strict_quarantine`, `pos_display_enabled`, `merchant_discount_publish`, `push_bridge_enabled`, `classroom_federated_sync`, `public_nostr_scope_enabled`, `fiat_rate_secondary_only`), with zero wire-protocol or closed-community security weakening.

### 4.2 Decision 2 — `1-Click Sovereign Exit` Reframing
- Reframe `services/relay-server/src/sovereign_export.rs` and all architectural/user documentation strictly around **hardware- and VPS-migration, disaster recovery, and full community data portability without vendor or infrastructure lock-in** (retiring *"leave a managed host"* framing).
- **100% Cryptographic & Security Parity Preserved:**
  - Client-side `Owner`-signed `kind:30078` `manifest_event` (`NIP-07`/`NIP-46`, zero server private-key custody per `SEC-P2-001`).
  - Full bundle integrity verification (`events.jsonl`, `blossom/<sha256>`, `blossom_index.json`, `denylist_sha256.json`, `governance_state.json`, `community_profile_config`, `audit_log_chain.jsonl`, `manifest.json` + `manifest.sig`; planned `ADR-0007` extension adds `verified_merchant_storefronts` while always excluding `osm_oauth_credentials`).
  - Verified cross-engine round-trip portability across **Self-Hosted SQLite WAL <-> Self-Hosted PostgreSQL 16+** with `uploader_pubkey: null` preserved on Class B-2 Blossom and `NEG-11` Immutable Backup Purge Tombstone non-resurrection (`0` deleted content resurrected).

### 4.3 Decision 3 — Honest Release 1.1 Local AI Scope & `AiContextRef` Design Specification (Zero `core-types` Mutation Today)
1. **Opt-In Local Open-Weights LLM Posture (`Planned · Release 1.1`, Off by Default):**
   - Community AI remains strictly **opt-in, off-by-default** (`FF_ADMIN_AI_INTEGRATIONS_ENABLED = false`), and `Planned · Release 1.1`.
   - Designed strictly for **locally hosted open-weights LLMs** (e.g., `Ollama` or `llama.cpp`), typically paired with a community running its own Umbrel, Start9, or local workstation — with **zero mandatory cloud AI dependencies and zero Kijiji-managed AI proxies**.
   - **Two Planned Release 1.1 Surfaces:**
     1. **Townsquare Community Assistant:** Answers member questions grounded exclusively in sanitized public community context.
     2. **Workshop Personal Assistant (`apps/client_flutter/lib/features/workshop/`):** Opt-in helper inside the `DAG-02`-isolated Workshop module.
   - **Unconditional Architectural & Security Guardrails Preserved:**
     - Strictly routed behind `AiAssistantPort` (`BC-09`), Tier-1 `crates/adapter-ai-firewall`, and 16-class `crates/core-redaction` pre-egress scrubbing.
     - **`SEC-EXP-03`:** Strictly non-clickable plain-text rendering (zero linkification of `lightning:`, `nostr:`, `https://`, `http://`) with explicit UI inference-destination disclosure.
     - **`DAG-02` Compile-Time Isolation:** Zero compile-time dependency or runtime access to wallet seeds, `nsec`, transactions, `NIP-17` DMs, private cohorts (`#program-mothers`, `#board-private`, `#merchants`), or student homework.
     - **Read-Only HTTP MCP Only:** Pure-Rust `hyper`/`tokio` HTTP read-only MCP tool invocations (`0` `reqwest`, `0` `stdio` subprocess execution, `0` autonomous write/mutation tools), subject to fail-closed `PCA_AI_ALLOWED_UPSTREAMS` validation (`ADR-0006` §4.3 #3).
2. **Direct Codebase Observation (`crates/core-types/src/models.rs:737-751`) & Planned Release 1.1 `AiContextRef` Specification:**
   - Directly verified in `crates/core-types/src/models.rs:737-751`, `AiContextRef` currently defines **strictly three variants**:
     ```rust
     #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
     #[serde(tag = "kind", rename_all = "snake_case")]
     pub enum AiContextRef {
         PublicClassroomLesson {
             addressable_coord: String,
             sanitized_text: String,
         },
         CommunityCalendarEvent {
             event_id: String,
             sanitized_summary: String,
             is_cohort_private: bool,
         },
         VerifiedMerchantDirectoryEntry {
             shop_name: String,
             coarse_area_label: String,
             categories: Vec<String>,
         },
     }
     ```
   - `AiContextRef` does **NOT** yet cover general public Townsquare posts or community news.
   - **Planned Release 1.1 Tier-1 Additive Specification (Deferred — NOT Implemented Today):** To power the planned Release 1.1 Townsquare Community Assistant safely, a future Release 1.1 Tier-1 HITL PR will add a fourth variant:
     - `PublicTownsquarePost { event_id: String, channel_slug: String, is_public_channel: bool, sanitized_text: String }`
     - **Mandatory Fail-Closed Privacy Firewall Contract (`adapter-ai-firewall`):** Enforces a **strict positive channel allowlist** limited exclusively to public community channels (`#general`, `#announcements`, `community-news`) with `is_public_channel == true`, while **failing closed with `ErrorCode::AiPrivacyFirewallBlocked`** on `#program-mothers`, `#merchants`, `#board-private`, `#classroom-*`, any `NIP-17` DM, any `kind:31925` RSVP, any raw HTML/script or Zero-GPS violation, or any 16-class `core-redaction` hit.
   - **Strict Honesty Invariant:** `crates/core-types/src/models.rs` is **NOT modified today** (deferred strictly to Release 1.1 Tier-1 HITL implementation). All public documentation, docs-site pages, and website copy MUST state honestly that Local AI is opt-in, off-by-default, and `Planned · Release 1.1`.

### 4.4 Decision 4 — Strict Brand Separation (`Kijiji` vs. Independent Partner *The Sovereign Mother / Bitcoin Babies*)
- **Kijiji** (`getkijiji.com`, `docs.getkijiji.com`, `org.kijiji.community`) is strictly a neutral, community-agnostic MIT FOSS protocol and client/relay project.
- ***The Sovereign Mother / Bitcoin Babies*** (*Bitcoin Babies · Kimbo, Ruiru*) is strictly an independent launch and field-testing partner — **Community #1** — operating independently on its own domain and infrastructure. Neither documentation nor application shells may conflate Kijiji's open-source governance, licensing, or hosting with *The Sovereign Mother / Bitcoin Babies*.

---

## 5. Consequences

- **Positive:** Unambiguous pure-FOSS public-goods positioning ready for Bitcoin/open-source grant review; `$0` commercial/subscription ambiguity; reduced dead server flag surface (`FF_MANAGED_TENANT_PROVISIONING` removed); full retention of audited dual-engine SQLite WAL + PostgreSQL 16.8 TLS + Stage-2 OTel observability; 100% honest representation of Release 1.1 Local AI boundaries (`AiContextRef` spec locked before implementation).
- **Negative / Trade-Offs:** Requires coordinated filename migration (`docker-compose.managed.yml` -> `docker-compose.postgres-observability.yml`) and careful documentation audit across `docs/`, `docs-site/`, `infra/`, and website assets so no stale commercial/managed claims linger.
- **Follow-Up Actions:**
  1. Parallel grant-readiness lanes add root MIT `LICENSE`, remove `FF_MANAGED_TENANT_PROVISIONING` from `services/relay-server`, rename `infra/compose/docker-compose.managed.yml` / `.env.managed.example`, and synchronize `docs-site/`, website, and operational runbooks.
  2. When Release 1.1 begins, implement `AiContextRef::PublicTownsquarePost` and `crates/adapter-ai-firewall` positive public-channel allowlist under a dedicated Tier-1 HITL review and `NEG-14` regression suite.

---

## 6. Security, Privacy & Operational Impact

- **Security & Privacy (`security-auditor`):**
  - Removes unused `FF_MANAGED_TENANT_PROVISIONING` config surface (`startup_preflight.rs`, `ws_transport/mod.rs`), preserving strict 7-point fail-closed relay boot (`NEG-02`) and all `13` active kill switches.
  - Eliminates the entire threat class of Kijiji-operated cross-tenant managed AI proxies; all future Release 1.1 AI remains strictly opt-in, local open-weights (`Ollama` / `llama.cpp`), `DAG-02`-isolated, 16-class `core-redaction`-scrubbed, non-clickable plain text (`SEC-EXP-03`), and positive-allowlist gated (`AI_PRIVACY_FIREWALL_BLOCKED`).
  - Retains Stage-2 OTel R3.3 redaction (`infra/compose/otel-collector.yaml`) unchanged inside the renamed self-hosted PostgreSQL + Observability stack.
- **Operational Impact (`deploy-ops`):**
  - Zero runtime breakage for existing SQLite WAL BYOR nodes (`docker-compose.byor.yml` unchanged).
  - Self-Hosted PostgreSQL 16.8 TLS + Observability (`docker-compose.postgres-observability.yml` + `.env.postgres-observability.example`) preserves full dual-engine `sqlx` parity, VictoriaLogs (`30 d`), Prometheus, encrypted backups, `< 60 s` rollback, and `sovereign_export.rs` cross-engine hardware/VPS migration & disaster recovery.
- **Blast-Radius Tier Impact (`R3.4`):**
  - Root **`LICENSE`** (MIT) and **`docs/adr/ADR-0008-pure-foss-self-hosting-and-local-ai-scope.md`** are **Tier 1 (`HITL_REQUIRED`)** in [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md).
  - `infra/compose/docker-compose.postgres-observability.yml` and `infra/compose/.env.postgres-observability.example` remain within narrow Tier-2 `infra/compose/**`, while `infra/compose/otel-collector.yaml` remains strictly **Tier 1** (evaluated prior to Tier-2 `infra/compose/**`). All existing §4 Tier 1/2/3 globs remain intact.

---

## 7. Verification Criteria

1. **Root MIT `LICENSE` & Zero Commercial-Hosting Claims:** Repository root contains MIT `LICENSE` (`Copyright (c) 2026-2027 Ramon Korpel / Kijiji Contributors`); active website, `docs-site/`, `README.md`, and Compose manifests contain zero references to paid Kijiji hosting tiers, managed relay subscriptions, or Kijiji-managed AI proxies.
2. **Dead Flag Removal (`14 -> 13` / `9 -> 8`):** `FF_MANAGED_TENANT_PROVISIONING` and `managed_tenant_provisioning` have **`0` matches** across `services/relay-server/`, `infra/compose/`, and active operational docs; `RelayFeatureFlagsConfig` tests pass across all `8` core flags (`13` live server `FF_*` flags total) with fail-closed boot preflight intact.
3. **Self-Hosted PostgreSQL + Observability Compose Parity:** `docker compose -f infra/compose/docker-compose.postgres-observability.yml --env-file infra/compose/.env.postgres-observability.example config` validates cleanly with `0` real secrets (`<REDACTED_SECRET>` strictly) and Stage-2 `infra/compose/otel-collector.yaml` R3.3 redaction wired.
4. **Sovereign Exit Portability & `NEG-11` Parity:** `services/relay-server/src/sovereign_export.rs` tests prove `kind:30078` BIP-340 verification, SQLite WAL <-> PostgreSQL 16+ round-trip fidelity, `uploader_pubkey: null` on Class B-2, `community_profile_config` portability, secret exclusion (`osm_oauth_credentials` never exported), and `0` `NEG-11` tombstone resurrections.
5. **Honest Release 1.1 Local AI Boundary:** `crates/core-types/src/models.rs` retains strictly the `3` existing `AiContextRef` variants (`PublicClassroomLesson`, `CommunityCalendarEvent`, `VerifiedMerchantDirectoryEntry`) with zero premature code mutation; `FF_ADMIN_AI_INTEGRATIONS_ENABLED` defaults to `false`; all public docs accurately label Local AI as opt-in `Planned · Release 1.1`.
6. **Non-Destructive ADR Hygiene & Offline R3 Gate:** `ADR-0004` and `ADR-0006` retain their original `Accepted` prose intact with explicit header cross-references to `ADR-0008`; `BOUNDED_CONTEXTS_AND_TIER_MAP.md` preserves all §4 Tier 1/2/3 globs; `just verify-r3-gate` and `cargo test --workspace --offline` pass `100% --offline` with `0` regressions.
