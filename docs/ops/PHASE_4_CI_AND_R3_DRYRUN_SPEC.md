# Phase 4 Slice 6: Portable CI/CD Verification Pipeline, Cross-Platform FFI Export Audit & Synthetic R3 Dry-Run Playbook

- **Document Status:** `Phase 4 Slice 6 Operational & R3 Readiness Specification (Amended per SEC-P4S6-SPEC-07, SEC-P4S6-SPEC-10, SEC-P4S6-SPEC-11 — Ready for Security Re-Verification & Tier-1 HITL Execution)`
- **Owner Role:** `deploy-ops` (Exclusive Write Path: `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md`)
- **Date (UTC):** `2026-12-14`
- **Baseline Commit:** `924c245` (`feat(phase4-finetune-r2): real Nostr kind:30402 market, BIP-173 BOLT11, scannable QR, DM requests & UX polish`)
- **Governance, Cross-Spec Sync & Tier-1 Notice (`SEC-P4S6-SPEC-07`):**
  - This document is a specification owned by `deploy-ops` (`docs/ops/**`).
  - **Cross-Spec Alignment with `ARCH-P4S6-001`:** This specification is explicitly synchronized with [`docs/architecture/PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md`](../architecture/PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md) (§0 & §7) on two unified Phase 4 Slice 6 invariants:
    1. **Unified 17 Live Production C-ABI Exports:** Both specifications enforce the exact **17** live production `pca_runtime_*` C-ABI symbols verified in [`crates/app-runtime/src/ffi_cabi.rs`](../../crates/app-runtime/src/ffi_cabi.rs) (`L155–L934`) with **0** `test-ffi-harness` or undeclared `pca_runtime_*` exports.
    2. **Unified Tier-1 (`HITL_REQUIRED`) File Manifest:** All downstream runnable implementation files specified herein—`.github/workflows/ci.yml`, `justfile`, `scripts/**` (`scripts/check_prod_ffi_exports.mjs`, `scripts/check_prod_ffi_exports.test.mjs`, `scripts/check_governance_ci.mjs`, `scripts/verify_web_sri_and_csp.mjs`), and `deny.toml` (if amended)—classify as **Tier 1 (`HITL_REQUIRED`)** alongside the Rust, migration, and test Tier-1 paths in `ARCH-P4S6-001` §7.1 under [`BOUNDED_CONTEXTS_AND_TIER_MAP.md`](../architecture/BOUNDED_CONTEXTS_AND_TIER_MAP.md) §4 and `.agents/hooks/guard.mjs` (explicit Tier-1 globs + Default-Deny for `scripts/**`). They MUST be implemented strictly under Human-authorized Phase 4 Slice 6 execution and independently verified under `author != verifier` separation (`code-reviewer`, `qa-strategist`, `security-auditor`, `bugfix-triage`, `deploy-ops`).
- **Upstream Traceability & Verified Inputs:**
  - [`docs/architecture/PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md`](../architecture/PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md) (`ARCH-P4S6-001` §0 & §7 — Unified 17-export C-ABI contract, `DAG-03` boundaries, and unified Tier-1 HITL manifest)
  - [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) (§2 L27 Phase 4 Exit Criteria, §3 L42 R3 Phase 4 Embedding)
  - [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) (Pillars `R3.1`–`R3.8` & §3 L116 Phase 4 R3 Gate)
  - [`docs/ops/DEPLOYMENT_AND_ROLLBACK_BASELINE.md`](DEPLOYMENT_AND_ROLLBACK_BASELINE.md) (Environment Promotion, R3.5, R3.6)
  - [`docs/ops/PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md`](PHASE_3_HOSTING_CICD_AND_SOVEREIGNTY_EVAL.md) (§4.1 7-Stage Portable CI, §4.2 Sovereign Observability, §4.3 Rollback)
  - [`docs/adr/ADR-0005-supporting-services-push-scanning-and-cicd.md`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) (`Accepted` — Portable CI, Offline Signing Separation, FOSS Bundle)
  - [`docs/workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md`](../workflow/HOOKS_AND_SANDBOX_BLUEPRINT.md) (`.agents/hooks.json` & Sandbox Guardrails)
  - [`docs/planning/PHASE_3_GATE_CHECKLIST.md`](../planning/PHASE_3_GATE_CHECKLIST.md) (§4 Carry-Forwards incl. `QA-P3-ADV-02`)
  - [`docs/reviews/qa-phase4-finetune-r2-gate.md`](../reviews/qa-phase4-finetune-r2-gate.md) (§1 PE32+ verification & §4 Residual Info `QA-FT2-06`)
  - Workspace runtime baselines inspected directly: `justfile`, `.agents/hooks.json`, `.agents/hooks/guard.mjs`, `.agents/hooks/guard.test.mjs`, `deny.toml`, `Cargo.toml`, `crates/app-runtime/src/ffi_cabi.rs`, `apps/client_flutter/web/index.html`, `apps/client_flutter/lib/presentation/widgets/master_chrome.dart`.

---

## 1. Portable CI/CD Verification Pipeline Blueprint (`.github/workflows/ci.yml` — Pillar R3.5, Tier 1 `HITL_REQUIRED`)

### 1.1 Supply-Chain, Least-Privilege & Sovereignty Contract

Per [`ADR-0005`](../adr/ADR-0005-supporting-services-push-scanning-and-cicd.md) §4 #4–#5, [`10-security-invariants.md`](../../.agents/rules/10-security-invariants.md), and [`AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) Pillar R3.5, the Phase 4 Slice 6 CI workflow MUST satisfy six non-negotiable invariants:

1. **Zero Mutable Action Tags & Live Upstream Version Verification (`SEC-P4S6-SPEC-11`):** Every `uses:` entry in `.github/workflows/*.yml` MUST pin a full 40-character hexadecimal Git commit SHA with a trailing human-readable release comment (e.g., `# v4.2.2`). Mutable tags (`@v4`, `@main`, `@latest`) are forbidden and mechanically rejected by Job 1 (`governance-and-hooks`).
   - **Pre-Commit SHA & Toolchain Mirror Verification Rule (Zero Guessed SHAs or Broken Version Pins):** During `.github/workflows/ci.yml` authoring (before commit), the Human-directed implementer MUST verify **both** (a) every pinned CI toolchain version (`rustc`, `Flutter`, `just`, `Node.js`) against live upstream release mirrors (`static.rust-lang.org` / `rustup`, Flutter stable `releases_linux.json`, GitHub Releases for `casey/just`, Node.js LTS index) so zero broken or non-existent toolchain pins are committed, and (b) every exact 40-char Action commit SHA from the upstream repository's signed/annotated release tag via:
     ```bash
     git ls-remote --tags https://github.com/<owner>/<repo>.git "refs/tags/<tag>" "refs/tags/<tag>^{}"
     ```
     Always pin the dereferenced commit SHA (`^{}` when annotated), never a tag object SHA or unverified memory string.
2. **Strict Least-Privilege Token Permissions & Anti-Injection Triggers (`SEC-P4S6-SPEC-07`):** Top-level workflow `permissions:` MUST be set strictly to `contents: read`, AND **every job-level `permissions:` block** is audited so **no job** in PR/branch CI may elevate any `write` scope (`contents: write`, `packages: write`, `id-token: write`, `security-events: write`, `actions: write`, `write-all`, etc.). Dangerous `pull_request_target` and `workflow_run` triggers are rejected fail-closed, and untrusted `${{ github.event.* }}` / `${{ github.head_ref }}` expression interpolations inside `run:` shell blocks are forbidden (anti-script-injection; pass metadata strictly via step `env:` variables).
3. **Zero Production Secrets & Zero Release Signing Keys in CI (`SEC-P3-04`):** PR and `master` verification CI runs with **zero** `secrets.*` references, zero cloud keys, zero Spark/FCM/APNs credentials, and zero APK/OpenPGP/`minisign`/Nostr release signing keys.
4. **Offline-Deterministic Database & Package Guarantees:**
   - Top-level `env: SQLX_OFFLINE: "true"` matches `justfile:5` (`export SQLX_OFFLINE := "true"`).
   - Rust tests/lints execute against pinned `Cargo.lock`; Flutter tests/web build execute against pinned `apps/client_flutter/pubspec.lock` with `--no-pub` after initial dependency restore and `--no-web-resources-cdn` for Web builds.
5. **Bounded Compute & Concurrency Hygiene:** Every job declares an explicit `timeout-minutes` ceiling; PR runs configure `concurrency` cancel-in-progress while never cancelling `master`/`main` merge verification runs.
6. **Zero CI Vendor Lock-In (`ADR-0005` §4 #5):** Every substantive verification command delegates to portable `justfile` recipes and zero-dependency Node/Cargo/Flutter CLIs so the exact same pipeline executes identically on **GitHub Actions**, **self-hosted Forgejo/Gitea Actions**, **Woodpecker CI**, or local developer/agent sandboxes.

### 1.2 Three-Job Phase 4 CI Topology (Mapped to Phase 3 7-Stage Pipeline)

```mermaid
flowchart LR
    Trigger["push (master) / pull_request"] --> J1["Job 1: governance-and-hooks\n(Stage 0 + Secret/DAG-03/SHA-Pin Guard)\nTimeout: 10m"]
    J1 --> J2["Job 2: rust-lint-security-and-3x-test\n(Stages 1-5 Rust + PE/ELF/Mach-O FFI\n+ cargo-deny + 3x Flake Gate)\nTimeout: 25m"]
    J1 --> J3["Job 3: flutter-lint-and-3x-test\n(Stages 1-3b Flutter + Host FFI Parity\n+ 3x Flake + Offline Web SRI/CSP)\nTimeout: 25m"]
```

- **Fail-Fast Sequencing:** Job 1 (`governance-and-hooks`) runs first (`<= 1 min`). If governance hooks, rule caps, secret hygiene, `DAG-03`, SHA-pinning, or PR Blast-Radius guards fail, Jobs 2 and 3 do not burn runner compute. Once Job 1 passes, Jobs 2 and 3 fan out in parallel.
- **Toolchain Alignment & Upstream Release Mirror Verification (`SEC-P4S6-SPEC-11`):**
  - Pinned CI toolchain versions (`rustc`, `Flutter`, `just`) and 40-character Action SHAs MUST be verified against live upstream release mirrors during `.github/workflows/ci.yml` authoring so **zero** broken or non-existent toolchain pins are committed.
  - Rust workspace MSRV `rust-version = "1.82"` (`Cargo.toml:29`); pin CI `rustc` explicitly to a live upstream-verified stable version compatible with `Cargo.lock` (matching local `rustc --version` / `rust-toolchain.toml` and verified on `static.rust-lang.org`).
  - Flutter SDK constraint `>=3.13.0 <4.0.0` (`apps/client_flutter/pubspec.yaml:7`); pin CI `flutter-version` explicitly to a live upstream-verified stable release compatible with `apps/client_flutter/pubspec.lock`.
  - Node.js `22.x` LTS (e.g., `22.13.1`, verified against Node.js upstream releases, providing native `node:test`, `node:crypto`, and ESM zero-dependency execution).
  - `just` `1.x` (pinned to a live upstream-verified `casey/just` GitHub release compatible with `justfile`).

### 1.3 Complete Normative `.github/workflows/ci.yml` Blueprint (Tier 1 `HITL_REQUIRED`)

> [!IMPORTANT]
> **Pre-Commit Resolution (`SEC-P4S6-SPEC-11`):** Every `<PINNED_40_CHAR_SHA_*>` placeholder AND every pinned CI toolchain version (`<VERIFIED_RUST_STABLE>`, `<VERIFIED_FLUTTER_STABLE>`, `<VERIFIED_JUST_VERSION>`, `node-version`) below MUST be verified against live upstream release mirrors and `git ls-remote --tags` when Human-authorized Slice 6 implementation authors `.github/workflows/ci.yml`. Zero mutable tags and zero broken/non-existent toolchain pins are permitted.

```yaml
name: Phase 4 R3 Verification Pipeline

on:
  push:
    branches: ["master", "main"]
  pull_request:
    branches: ["master", "main"]

# Strict least-privilege permissions (zero write scopes, zero secrets in PR CI)
permissions:
  contents: read

concurrency:
  group: pca-ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

env:
  SQLX_OFFLINE: "true"
  CARGO_TERM_COLOR: always
  RUST_BACKTRACE: "1"

jobs:
  # ---------------------------------------------------------------------------
  # Job 1: Governance, Antigravity Hooks, Rule Caps, Secret Hygiene, DAG-03,
  #        Workflow SHA-Pinning Self-Audit & PR Blast-Radius Diff-Cap Guard
  # ---------------------------------------------------------------------------
  governance-and-hooks:
    name: "Job 1: Governance, Hooks, Secrets & DAG-03"
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Checkout repository (full history on PR for diff-cap audit)
        uses: actions/checkout@<PINNED_40_CHAR_SHA_CHECKOUT> # v4.x.y
        with:
          persist-credentials: false
          fetch-depth: 0

      - name: Setup pinned Node.js 22
        uses: actions/setup-node@<PINNED_40_CHAR_SHA_SETUP_NODE> # v4.x.y
        with:
          node-version: "22.13.1"

      - name: Run Antigravity lifecycle hook self-tests (.agents/hooks/guard.test.mjs)
        run: node --test .agents/hooks/guard.test.mjs

      - name: Run production FFI export-table parser self-tests (QA-FT2-06)
        run: node --test scripts/check_prod_ffi_exports.test.mjs

      - name: Run portable governance, rule-cap, secret, DAG-03 & SHA-pin checks
        env:
          CI_EVENT_NAME: ${{ github.event_name }}
          CI_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          CI_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: node scripts/check_governance_ci.mjs

  # ---------------------------------------------------------------------------
  # Job 2: Rust Clippy (Default + Test Harness), Zero-lopdf, Cross-Platform
  #        Export-Table FFI Audit, cargo-deny & 3x Zero-Flake Rust Test Gate
  # ---------------------------------------------------------------------------
  rust-lint-security-and-3x-test:
    name: "Job 2: Rust Lint, Security, FFI Export Table & 3x Tests"
    needs: [governance-and-hooks]
    runs-on: ubuntu-latest
    timeout-minutes: 25
    steps:
      - name: Checkout repository
        uses: actions/checkout@<PINNED_40_CHAR_SHA_CHECKOUT> # v4.x.y
        with:
          persist-credentials: false

      - name: Setup pinned Node.js 22 (for check-zero-lopdf & check-prod-ffi-exports)
        uses: actions/setup-node@<PINNED_40_CHAR_SHA_SETUP_NODE> # v4.x.y
        with:
          node-version: "22.13.1"

      - name: Setup pinned Rust toolchain + clippy
        uses: dtolnay/rust-toolchain@<PINNED_40_CHAR_SHA_RUST_TOOLCHAIN> # pinned stable
        with:
          toolchain: "<VERIFIED_RUST_STABLE>" # verified against live upstream rustup mirror (SEC-P4S6-SPEC-11)
          components: clippy

      - name: Cache Cargo registry & build artifacts
        uses: Swatinem/rust-cache@<PINNED_40_CHAR_SHA_RUST_CACHE> # v2.x.y

      - name: Setup pinned just runner
        uses: extractions/setup-just@<PINNED_40_CHAR_SHA_SETUP_JUST> # v2.x.y
        with:
          just-version: "<VERIFIED_JUST_VERSION>" # verified against live casey/just releases (SEC-P4S6-SPEC-11)

      - name: Prefetch locked Cargo crates (strictly --locked)
        run: cargo fetch --locked

      - name: Lint Rust workspace & test-ffi-harness parity (-D warnings)
        run: just lint-rust

      - name: Verify SEC-P3-03 zero lopdf in services/relay-server
        run: just check-zero-lopdf

      - name: Verify QA-FT2-06 production FFI export table (ELF/PE/Mach-O, 17 prod / 0 test)
        run: just check-prod-ffi-exports

      - name: Run cargo-deny policy check against root deny.toml (licenses, bans, sources, advisories)
        uses: EmbarkStudios/cargo-deny-action@<PINNED_40_CHAR_SHA_CARGO_DENY> # v2.x.y
        with:
          command: check advisories licenses bans sources
          arguments: --locked

      - name: Run Rust test suite 3x consecutively (Pillar R3.5 zero-flake gate)
        run: |
          for run in 1 2 3; do
            echo "=== Rust Test Run ${run}/3 (SQLX_OFFLINE=true, --offline) ==="
            just test-rust
          done

  # ---------------------------------------------------------------------------
  # Job 3: Host FFI cdylib Build, Dart Analyze, 3x Flutter + Live FFI Parity
  #        Tests & Offline Web Build with SHA-384 SRI + Strict CSP Verification
  # ---------------------------------------------------------------------------
  flutter-lint-and-3x-test:
    name: "Job 3: Flutter Analyze, 3x FFI-Parity Tests & Offline Web SRI"
    needs: [governance-and-hooks]
    runs-on: ubuntu-latest
    timeout-minutes: 25
    steps:
      - name: Checkout repository
        uses: actions/checkout@<PINNED_40_CHAR_SHA_CHECKOUT> # v4.x.y
        with:
          persist-credentials: false

      - name: Setup pinned Node.js 22 (for Web SHA-384 SRI & CSP verification)
        uses: actions/setup-node@<PINNED_40_CHAR_SHA_SETUP_NODE> # v4.x.y
        with:
          node-version: "22.13.1"

      - name: Setup pinned Rust toolchain (host test-ffi-harness cdylib)
        uses: dtolnay/rust-toolchain@<PINNED_40_CHAR_SHA_RUST_TOOLCHAIN> # pinned stable
        with:
          toolchain: "<VERIFIED_RUST_STABLE>" # verified against live upstream rustup mirror (SEC-P4S6-SPEC-11)

      - name: Cache Cargo registry & build artifacts
        uses: Swatinem/rust-cache@<PINNED_40_CHAR_SHA_RUST_CACHE> # v2.x.y

      - name: Setup pinned just runner
        uses: extractions/setup-just@<PINNED_40_CHAR_SHA_SETUP_JUST> # v2.x.y
        with:
          just-version: "<VERIFIED_JUST_VERSION>" # verified against live casey/just releases (SEC-P4S6-SPEC-11)

      - name: Setup pinned Flutter SDK
        uses: subosito/flutter-action@<PINNED_40_CHAR_SHA_FLUTTER_ACTION> # v2.x.y
        with:
          flutter-version: "<VERIFIED_FLUTTER_STABLE>" # verified against live Flutter stable mirror (SEC-P4S6-SPEC-11)
          channel: "stable"
          cache: true

      - name: Prefetch locked Cargo crates & Flutter pub dependencies
        run: |
          cargo fetch --locked
          cd apps/client_flutter && flutter pub get --enforce-lockfile

      - name: Build host Rust app-runtime cdylib with test-ffi-harness
        run: just build-ffi-test-dylib

      - name: Run Dart static analyzer (--fatal-infos)
        run: just lint-flutter

      - name: Run Flutter test suite 3x consecutively including live Rust FFI parity (0 flakes)
        run: |
          for run in 1 2 3; do
            echo "=== Flutter Test Run ${run}/3 (--no-pub --concurrency=4) ==="
            just test-flutter-only
          done

      - name: Build offline Web Companion (--no-web-resources-cdn) & verify SHA-384 SRI + CSP
        run: just verify-web-build-sri
```

> [!NOTE]
> **Cross-OS Verification Matrix (Optional Nightly / Release / Pre-Tag Extension):** Running Job 2's `just check-prod-ffi-exports` and Job 3's host FFI parity test on `ubuntu-latest` (ELF `.so`), `windows-latest` (PE32+ `.dll`), and `macos-latest` (Mach-O `.dylib`) is strongly recommended on release tags and `master` pushes (or via `workflow_dispatch`) so all three native binary formats in `scripts/check_prod_ffi_exports.mjs` execute live against real compiled `app-runtime` cdylibs on every release cut, while keeping PR CI fast on `ubuntu-latest` + unit-testing all three parsers via `scripts/check_prod_ffi_exports.test.mjs` on every PR.

### 1.4 Deterministic Sub-Check Specifications

#### A. Job 1 — `scripts/check_governance_ci.mjs` (Zero-Dependency Node ESM, Tier 1)
Executes six fail-closed checks on every push and PR (also runnable locally as `just check-governance`):
1. **Zero Deprecated `.agents/workflows/**`:** Recursively walks `.agents/` and `_agents/` (case-insensitive) and exits `1` if any `workflows` directory or `.md` file inside it exists (`AGENTS.md` #1, `60-antigravity-hygiene.md`).
2. **Antigravity Rule Byte-Cap (`< 24,000 B`):** Measures UTF-8 byte size of `AGENTS.md`, `GEMINI.md`, and every `.agents/rules/*.md`. Exits `1` if any file `>= 24_000` bytes (current observed max: `AGENTS.md = 2,867 B`; total across all 9 files `= 14,855 B`), and verifies every `.agents/rules/*.md` has valid YAML `trigger:` frontmatter (`always_on`, `model_decision`, or `glob`).
3. **Zero Real Secrets in Tracked Repository Files (`10-security-invariants.md` #1, `SEC-P4S0-08`):** Invokes `git` strictly via `execFileSync('git', ['ls-files', '-z'])` (zero shell interpolation), skips binary assets by NUL-byte sniff, and evaluates `detectRealSecretLiteral()` imported directly from `.agents/hooks/guard.mjs` (`AIza...`, `AQ.Ab8...`, `AKIA...`, `gh[pousr]_...`, `-----BEGIN ... PRIVATE KEY-----`) with **zero blanket `tests/**` exemptions**. Fails closed on any match (listing only `file:line` and pattern name — **never** echoing matched secret text into CI logs!).
4. **`DAG-03` Forbidden Presentation Import Guard (`BOUNDED_CONTEXTS_AND_TIER_MAP.md` §2.1, `ARCH-P4S6-001` §0 #3, `SEC-P4S6-SPEC-07`):** Scans every `*.dart` file under `apps/client_flutter/lib/presentation/**`. Strips `//` line comments, `///` doc comments, and `/* ... */` block comments **before** matching `^\s*(?:import|export|part)\s+['"]([^'"]+)['"]` (preventing false positives on existing `/// Strictly Tier 3 (DAG-03): ZERO dart:ffi ...` doc comments observed across 23 presentation files!). Exits `1` if any actual directive imports **`dart:ffi`**, **`dart:io`**, **`dart:js_interop`**, **`dart:html`**, **`package:web`**, **`core/security`**, **`rust_ffi_runtime_facade`**, or **`package:ffi`**.
5. **CI Supply-Chain & Anti-Injection Self-Audit (`.github/workflows/*.yml`, `SEC-P4S6-SPEC-07`):** Parses every workflow file under `.github/workflows/` and fails closed on any violation of:
   - **Top-Level AND Job-Level `permissions:` Audit:** Top-level `permissions:` MUST explicitly declare `contents: read` with zero `write` scopes, AND every **job-level** `permissions:` block across the workflow MUST be inspected so **no job** elevates any `write` permission (`*: write`, `write-all`, etc.) in PR CI;
   - **Dangerous Trigger Ban:** Reject `pull_request_target` and `workflow_run` triggers fail-closed;
   - **Anti-Script-Injection Guard:** Reject untrusted `${{ github.event.* }}` and `${{ github.head_ref }}` expression interpolations inside any `run:` shell block (metadata must be passed strictly through step `env:` maps, never interpolated into shell strings);
   - **100% 40-Char SHA Pinning:** Every `uses:` line matches `/^\s*-?\s*uses:\s+[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}(\s+#.*)?$/` (rejecting mutable `@v4`/`@main`/short SHAs);
   - **Zero CI Secrets:** Zero `secrets.` references appear in PR verification workflow `.github/workflows/ci.yml`.
6. **Stage 0 PR Blast-Radius Audit (Advisory on Human PRs / Fail-Closed on `r3-auto/*` or `dryrun/r3-*` Branches, `SEC-P4S6-SPEC-07`):**
   - Strictly validates `CI_BASE_SHA` and `CI_HEAD_SHA` against **`/^[0-9a-f]{40}$/`** (failing closed on malformed or missing SHAs during `pull_request` events) and invokes `git` strictly via **`execFileSync('git', ['diff', '--numstat', `${baseSha}...${headSha}`], { encoding: 'utf8' })`** — **zero shell interpolation** (`execSync` / shell strings strictly forbidden!).
   - Uses `classifyPath()` imported directly from `.agents/hooks/guard.mjs` across the diff output to compute changed file count, total added+deleted LOC, and highest Blast-Radius Tier (`1`, `2`, `3`).
   - On autonomous R3 branches (`r3-auto/*` / `dryrun/r3-*`): **hard-fails** if any Tier-1 path is modified (`> 0` LOC), if Tier-2 changes exceed `8 files / 300 LOC`, or if Tier-3 changes exceed `5 files / 150 LOC`.

#### B. Job 2 — `cargo-deny` Operational Alignment (`deny.toml`)
- Root [`deny.toml`](../../deny.toml) is already present and verified with:
  - `[advisories] version = 2, yanked = "deny"`
  - `[licenses] version = 2` (OSI allowlist: `MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `CC0-1.0`, `Unlicense`)
  - `[bans] multiple-versions = "warn", wildcards = "deny"`, plus `reqwest` explicitly denied (`DAG-01`; verified `0` occurrences in `Cargo.lock`!)
  - `[sources] unknown-registry = "deny", unknown-git = "deny"`, `crates.io` index only.
- **Honest First-Run Operational Note:** Because `cargo-deny` is not pre-installed in the local Windows sandbox (`Get-Command cargo-deny` returned empty), the first live CI run of `cargo deny check advisories licenses bans sources --locked` will validate the entire transitive `Cargo.lock` license graph (including `axum`, `sqlx`, `k256`, `lopdf`). If any benign OSI transitive license (e.g., `BSL-1.0`, `MPL-2.0`, or `CDLA-Permissive-2.0` from `webpki-roots`) surfaces, adding it to `deny.toml` is a **Tier-1 (`HITL_REQUIRED`)** change requiring `security-auditor` + Human sign-off—never silently bypassed with `continue-on-error: true`.
- **Air-Gapped / Self-Hosted Runner Mode:** On zero-egress Forgejo/Woodpecker runners, run `cargo deny --offline check licenses bans sources` offline and run `advisories` against a periodically synced local `advisory-db` mirror (`--disable-fetch`).

#### C. Job 3 — Offline Web Build, SHA-384 SRI Stamping & CSP Gate (`scripts/verify_web_sri_and_csp.mjs`, Tier 1)
Mapped directly to [`apps/client_flutter/web/index.html:6-13`](../../apps/client_flutter/web/index.html) (`<meta name="referrer" content="no-referrer">`, strict CSP, and `integrity="sha384-PLACEHOLDER_FILLED_BY_HERMETIC_BUILD"`) and [`ADR-0002`](../adr/ADR-0002-client-platform-and-shared-core.md) / `SEC-EXP-04`:
1. Execute inside `apps/client_flutter/`:
   ```bash
   flutter build web --no-pub --no-web-resources-cdn
   ```
2. `scripts/verify_web_sri_and_csp.mjs` operates strictly on the build output directory `apps/client_flutter/build/web/` (never mutating Git-tracked `apps/client_flutter/web/index.html`) and enforces all five fail-closed checks (`SEC-P4S6-SPEC-07`):
   - Reads `build/web/flutter_bootstrap.js` and computes `const digest = "sha384-" + crypto.createHash("sha384").update(bytes).digest("base64")`.
   - Replaces `sha384-PLACEHOLDER_FILLED_BY_HERMETIC_BUILD` in `build/web/index.html` with `digest`, writes back `build/web/index.html`, and re-reads to assert:
     1. **Zero Placeholders:** Zero `PLACEHOLDER_FILLED_BY_HERMETIC_BUILD` tokens remain in `build/web/index.html`.
     2. **Universal `<script>` SHA-384 SRI & Zero Inline Scripts:** Enumerate **EVERY** `<script ...>...</script>` tag in `build/web/index.html` and assert:
        - **ZERO** inline `<script>` blocks exist (every `<script>` tag MUST have an empty/whitespace-only body and a local relative `src` attribute — zero `http://`, `https://`, or protocol-relative `//` script `src`);
        - **EVERY** `<script>` tag carries `crossorigin="anonymous"` and a `sha384-<base64>` `integrity` attribute matching the freshly computed SHA-384 hash of that local file on disk inside `build/web/` byte-for-byte (rejecting path traversal outside `build/web/`).
     3. **Strict CSP Including `connect-src` Lock:** Strict `<meta http-equiv="Content-Security-Policy" ...>` tag retains `default-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, contains **zero** `'unsafe-eval'` (JS) and **zero** `'unsafe-inline'`, AND asserts **`connect-src` strictly equals `'self' wss:`** (explicitly forbidding `*`, `http:`, and `https:` in `connect-src`).
     4. **Strict Referrer Policy:** Assert `<meta name="referrer" content="no-referrer">` is present in `build/web/index.html`.
     5. **Recursive Offline Sovereignty CDN Scan:** Recursively walk and scan **ALL** `build/web/**/*.{js,html}` files (not only `flutter_bootstrap.js` and `index.html`) to verify **zero** external CDN URLs (`https://unpkg.com`, `https://www.gstatic.com`, `https://fonts.googleapis.com`, `https://fonts.gstatic.com`, `gstatic.com/flutter-canvaskit`, `cdn.jsdelivr.net`, `cdnjs.cloudflare.com`, etc.), proving self-hostable offline sovereignty on any BYOR Caddy node.

### 1.5 Portable Runner & `justfile` Parity Matrix (`ADR-0005` §4 #5)

| Verification Gate | Local / Sandbox (`just`) | GitHub Actions (`.github/workflows/ci.yml`) | Forgejo / Woodpecker CI (Portable Container) |
|---|---|---|---|
| Governance, Hooks, Secrets, `DAG-03`, SHA-Pin | `just check-governance` | Job 1: `governance-and-hooks` | `node:22-alpine` -> `just check-governance` |
| Rust Clippy (`default` + `test-ffi-harness`) | `just lint-rust` | Job 2: `rust-lint-security-and-3x-test` | Pinned Rust OCI -> `just lint-rust` |
| `SEC-P3-03` Zero `lopdf` in `relay-server` | `just check-zero-lopdf` | Job 2: `rust-lint-security-and-3x-test` | Pinned Rust+Node OCI -> `just check-zero-lopdf` |
| `QA-FT2-06` Cross-Platform FFI Export Table | `just check-prod-ffi-exports` | Job 2: `rust-lint-security-and-3x-test` | Pinned Rust+Node OCI -> `just check-prod-ffi-exports` |
| Rust License / Ban / Source / CVE Policy | `cargo deny check --locked` | Job 2: `cargo-deny-action@<SHA>` | Pinned `cargo-deny` OCI -> `cargo deny check` |
| 3× Repeated Rust Tests (`NEG-01..15`, R3.3) | `just test-rust` (×3) | Job 2: 3× loop (`SQLX_OFFLINE=true`) | Pinned Rust OCI -> 3× `just test-rust` |
| Flutter Analyze + 3× Live FFI Parity Tests | `just build-ffi-test-dylib`, `just lint-flutter`, `just test-flutter-only` (×3) | Job 3: `flutter-lint-and-3x-test` | Pinned Rust+Flutter OCI -> same `just` targets |
| Offline Web Build + SHA-384 SRI & CSP Check | `just verify-web-build-sri` | Job 3: `flutter-lint-and-3x-test` | Pinned Flutter+Node OCI -> `just verify-web-build-sri` |

---

## 2. Upgraded Cross-Platform `check-prod-ffi-exports` Specification (`QA-FT2-06` Closure)

### 2.1 Motivation: Replacing Raw Substring Matching (`justfile:28`)

In [`docs/reviews/qa-phase4-finetune-r2-gate.md:37`](../reviews/qa-phase4-finetune-r2-gate.md), `qa-strategist` logged residual info item **`QA-FT2-06`**: current `justfile:28` checks `buf.includes(Buffer.from(sym))` across raw binary bytes. Raw byte substring matching has two structural weaknesses:
1. **False-Pass Risk on Required Exports:** A symbol name appearing inside `.rdata`, panic strings, or DWARF/PDB debug sections passes `buf.includes(...)` even if `#[no_mangle]` or linker visibility accidentally omitted it from the dynamic export table.
2. **False-Failure / Fragility Risk on Forbidden Exports:** Conversely, a debug string or comment mentioning a test symbol would falsely trip substring matching, whereas genuine verification MUST prove the **linker-exported dynamic symbol table** itself contains every required production symbol and **zero** test-harness symbols.

### 2.2 Canonical Production vs. Forbidden FFI Export Contract

Verified directly against [`crates/app-runtime/src/ffi_cabi.rs`](../../crates/app-runtime/src/ffi_cabi.rs) (`L155–L934`) and synchronized verbatim with [`docs/architecture/PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md`](../architecture/PHASE_4_SLICE_6_LIVE_BOUNDARIES_AND_R3_CONTRACT.md) (`ARCH-P4S6-001` §0 & §7 — unified **17** live production C-ABI exports + unified Tier-1 HITL manifest including `justfile`, `.github/workflows/ci.yml`, `scripts/**`, `SEC-P4S6-SPEC-07`):

| Category | Exact Count | Canonical C-ABI Symbol Names (Normalized without Mach-O Leading `_`) | Enforcement Rule |
|---|---|---|---|
| **Required Production Exports** (`default` features) | **17** | `pca_runtime_alloc_bytes` (`L155`), `pca_runtime_free_bytes` (`L171`), `pca_runtime_free_string` (`L189`), `pca_runtime_new` (`L203`), `pca_runtime_provision_native` (`L268`), `pca_runtime_get_backup_words_json` (`L305`), `pca_runtime_complete_backup_quiz` (`L346`), `pca_runtime_provision_shop` (`L399`), `pca_runtime_get_shop_backup_words_json` (`L442`), `pca_runtime_complete_shop_backup_quiz` (`L483`), `pca_runtime_dispatch_json` (`L578`), `pca_runtime_query_wallet_snapshot_json` (`L623`), `pca_runtime_query_townsquare_feed_json` (`L662`), `pca_runtime_query_profile_state_json` (`L716`), `pca_runtime_query_private_dms_json` (`L757`), `pca_runtime_query_market_listings_json` (`L793`), `pca_runtime_drop` (`L934`) | **ALL 17 MUST exist in export table** (supersedes the 9-symbol subset in prior `justfile:28`). |
| **Forbidden `test-ffi-harness` Exports** (`#[cfg(feature = "test-ffi-harness")]`) | **4** | `pca_runtime_new_with_virtual_clock` (`L218`), `pca_runtime_advance_virtual_clock` (`L241`), `pca_runtime_credit_settled_receive_for_test` (`L833`), `pca_runtime_set_settlement_mode_for_test` (`L890`) | **0 permitted in export table** -> fail closed (exit `1`). |
| **Strict `pca_runtime_*` Allowlist Guard (Defense-in-Depth)** | **Exact Set** | Any exported symbol matching `/^pca_runtime_/` NOT in the 17-symbol Required Production list (or matching `/(_for_test|_virtual_clock|_test_harness)/i`) | **0 undeclared `pca_runtime_*` exports permitted** -> fail closed (exit `1`), preventing future test helpers from slipping past a static denylist. |

### 2.3 Zero-Dependency Export-Table Parser Specification (`scripts/check_prod_ffi_exports.mjs`)

- **Runtime & Dependencies:** Pure Node.js ESM (`>= 20.x`, verified `22.13.1`) importing **only** `node:fs`, `node:path`, `node:url`. **Zero** npm packages, zero external OS binaries (`dumpbin`, `nm`, `readelf`, `objdump` NOT required—100% deterministic across Windows, Linux, and macOS!).
- **CLI Interface:**
  - `node scripts/check_prod_ffi_exports.mjs [--dir target/prod-verify/debug]` (also supports explicit binary path `--file <path>` and `--expect-test-harness` optional mode for negative verification).
  - Discovers `app_runtime.dll`, `libapp_runtime.so`, `libapp_runtime.dylib` inside `--dir`. Exits `1` if `0` candidate cdylibs exist or if binary format magic is unrecognized (**fail-closed**).
- **Exact Binary Format Parsers (With Strict Bounds Validation):**

| Binary Format | Magic & Header Detection | Exact Export Table Extraction Algorithm | Strict Fail-Closed Guardrails |
|---|---|---|---|
| **Windows PE32 / PE32+** (`.dll`) | DOS magic `readUInt16LE(0) === 0x5A4D` (`MZ`); `e_lfanew = readUInt32LE(0x3C)` (strictly `>= 0x40`); PE sig `readUInt32LE(e_lfanew) === 0x00004550` (`PE\0\0`). | 1. Read COFF Header (`coffOff = e_lfanew + 4`): `numberOfSections` (`+2`), `sizeOfOptionalHeader` (`+16`).<br>2. Read Optional Header (`optOff = coffOff + 20`): `magic = readUInt16LE(optOff)` (`0x020B` PE32+ -> `numRvaOff = optOff + 108`, `dataDirOff = optOff + 112`; `0x010B` PE32 -> `numRvaOff = optOff + 92`, `dataDirOff = optOff + 96`).<br>3. Read `DataDirectory[0]` (`exportDirRva`, `exportDirSize`), strictly asserting `exportDirRva !== 0` and `exportDirSize >= 40`.<br>4. Parse Section Table (`optOff + sizeOfOptionalHeader`, `40 B` each) to build `rvaToOffset(rva)` (**`SEC-P4S6-SPEC-07` fix**): strictly require **`rva >= virtualAddress && (rva - virtualAddress) < sizeOfRawData`** AND **`pointerToRawData + (rva - virtualAddress) < buf.length`**, returning `pointerToRawData + (rva - virtualAddress)`. **Never** map `virtualAddress + max(virtualSize, sizeOfRawData)`; fail closed on any RVA landing in zero-padded BSS beyond `sizeOfRawData`.<br>5. At `expOff = rvaToOffset(exportDirRva)` (requiring `expOff + 40 <= buf.length`), read `IMAGE_EXPORT_DIRECTORY`: `numberOfFunctions` (`+20`), `numberOfNames` (`+24`), `addressOfFunctionsRva` (`+28`), `addressOfNamesRva` (`+32`), `addressOfNameOrdinalsRva` (`+36`), enforcing `numberOfFunctions <= 1_000_000` and `numberOfNames <= 1_000_000`.<br>6. For `i = 0..numberOfNames - 1`: read `ordinal = readUInt16LE(ordinalsOff + i * 2)` and assert **`ordinal < numberOfFunctions`** (`funcsOff + ordinal * 4 + 4 <= buf.length`), read `nameRva = readUInt32LE(namesOff + i * 4)`, translate via `rvaToOffset(nameRva)`, and read a NUL-terminated UTF-8 string capped strictly at **`<= 1024` bytes**. Verify corresponding function RVA is present (recording forwarded exports if `funcRva` falls inside `[exportDirRva, exportDirRva + exportDirSize)`). | Fail closed (`SEC-P4S6-SPEC-07`, `SEC-P4S6-SPEC-10`) if `e_lfanew < 0x40` or out of bounds, unsupported optional magic, `numberOfRvaAndSizes < 1`, `exportDirRva === 0`, `exportDirSize < 40`, RVA falls in zero-padded BSS beyond `sizeOfRawData` or exceeds `buf.length`, `numberOfFunctions > 1_000_000`, `numberOfNames > 1_000_000`, `ordinal >= numberOfFunctions`, missing NUL terminator / name `> 1024` bytes, or any table overflows `buf.length`. |
| **Linux ELF64 / ELF32** (`.so`) | Magic `0x7F 0x45 0x4C 0x46` (`\x7fELF`); `ei_class = buf[4]` (`2` = ELF64, `1` = ELF32); `ei_data = buf[5]` (`1` = LE, `2` = BE). | 1. Read Section Header Table metadata using **`BigInt` / safe-integer (`<= BigInt(Number.MAX_SAFE_INTEGER)` and `<= BigInt(buf.length)`) bounds checks** for `e_shoff`, `sh_offset`, and `sh_size` (`ELF64`: `e_shoff` u64 @ `+40`, `e_shentsize` u16 @ `+58`, `e_shnum` u16 @ `+60`; `ELF32`: `e_shoff` u32 @ `+32`, `e_shentsize` u16 @ `+46`, `e_shnum` u16 @ `+48`; handle ELF extended section count when `e_shnum === 0` by reading section 0's `sh_size` via `BigInt`).<br>2. Scan section headers and assert **strictly ONE `SHT_DYNSYM`** (`sh_type === 11`, failing closed on `0` or `> 1` `SHT_DYNSYM` sections); validate `sh_entsize > 0`, `sh_entsize >= 24` (ELF64) / `>= 16` (ELF32), **`sh_size % sh_entsize === 0`**, `BigInt(sh_offset) + BigInt(sh_size) <= BigInt(buf.length)`, and `sh_link` pointing to a valid `.dynstr` (`SHT_STRTAB`, `sh_type === 3`) whose `(dynstrOff, dynstrSize)` stays within `BigInt(buf.length)`.<br>3. Iterate all `Elf_Sym` entries (`ELF64`: `st_name` @ `+0`, `st_info` @ `+4`, `st_other` @ `+5`, `st_shndx` @ `+6`; `ELF32`: `st_name` @ `+0`, `st_info` @ `+12`, `st_other` @ `+13`, `st_shndx` @ `+14`).<br>4. Include symbol **strictly** when `st_shndx !== 0` (`!= SHN_UNDEF`), binding **`(st_info >> 4) ∈ {1 (STB_GLOBAL), 2 (STB_WEAK), 10 (STB_GNU_UNIQUE)}`** (`SEC-P4S6-SPEC-10`), and visibility `(st_other & 0x3) ∈ {0 (STV_DEFAULT), 3 (STV_PROTECTED)}`.<br>5. Read NUL-terminated symbol name at `dynstr_off + st_name` (capped at `<= 1024` bytes within `.dynstr`). | Fail closed (`SEC-P4S6-SPEC-10`) on `BigInt` / safe-integer overflow of `e_shoff`/`sh_offset`/`sh_size`, `e_shoff === 0`, missing or duplicate `SHT_DYNSYM` (`count !== 1`), invalid `sh_link`, `sh_entsize === 0` or `sh_size % sh_entsize !== 0`, symbol name `> 1024` bytes or unterminated, or any offset exceeding `.dynstr` or `buf.length`. |
| **macOS Mach-O 64-bit & Universal Fat** (`.dylib`) | **Universal Fat:** big-endian `readUInt32BE(0) === 0xCAFEBABE` (`FAT_MAGIC`, 20 B `fat_arch`) or `0xCAFEBABF` (`FAT_MAGIC_64`, 32 B `fat_arch_64`) -> read big-endian `nfat_arch`, enforce **`1 <= nfat_arch <= 16`** (preventing Java `.class` `0xCAFEBABE` confusion!), validate every slice `(offset, size)` satisfies `size >= 32` and `BigInt(offset) + BigInt(size) <= BigInt(buf.length)` (and lies past the fat header), then validate **EVERY** slice independently honoring its own LE/BE magic (all slices must pass!).<br>**Thin 64-bit:** honor **both** LE (`readUInt32LE(0) === 0xFEEDFACF`) and BE (`readUInt32BE(0) === 0xFEEDFACF`) magics, propagating endianness to all header, load-command, and `nlist_64` reads. | 1. Read `mach_header_64` (`32 B`, LE or BE per magic): `ncmds` (`+16`), `sizeofcmds` (`+20`), asserting `32 + sizeofcmds <= slice.length`.<br>2. Walk `ncmds` load commands (`cmd`, `cmdsize >= 8`, bounded within `32 + sizeofcmds`):<br>   - **Primary (dyld export trie):** `LC_DYLD_EXPORTS_TRIE` (`0x80000033` -> `dataoff` @ `+8`, `datasize` @ `+12`) OR `LC_DYLD_INFO` (`0x22`) / `LC_DYLD_INFO_ONLY` (`0x80000022` -> `export_off` @ `+40`, `export_size` @ `+44`). Iteratively traverse the ULEB128 export trie enforcing **visited-node cap `<= 200_000`** AND **edge/accumulated symbol length cap `<= 1024` bytes** (`SEC-P4S6-SPEC-10`): read `terminal_size`, if `> 0` record accumulated prefix, skip `terminal_size` bytes, read `child_count`, read NUL-terminated `edge_cstr` (`<= 1024` B), assert `(prefix.length + edge_cstr.length) <= 1024`, push `(prefix + edge_cstr, child_offset)` for each child.<br>   - **Fallback (`LC_SYMTAB` `0x02` + `LC_DYSYMTAB` `0x0B`):** If no export trie exists, scan `nlist_64` (`16 B` each, respecting LE/BE) over `iextdefsym..iextdefsym + nextdefsym` where `(n_type & 0x01) !== 0` (`N_EXT`), `(n_type & 0x10) === 0` (`!N_PEXT`), `(n_type & 0x0E) !== 0` (`!= N_UNDF`), `(n_type & 0xE0) === 0` (`!N_STAB`), reading NUL-terminated names `<= 1024` B within `stroff..stroff + strsize`.<br>3. Strip single leading C-ABI underscore (`sym.startsWith("_") ? sym.slice(1) : sym`). | Fail closed (`SEC-P4S6-SPEC-10`) if `nfat_arch < 1 || nfat_arch > 16` (rejects Java `.class`), any Fat slice has `size < 32` or `(offset, size)` overflows `buf.length`, unrecognized LE/BE magic, `cmdsize < 8`, out-of-bounds trie/symtab offset, ULEB128 overflow (`> 10` bytes), export trie exceeds `200_000` visited nodes or `1024`-byte edge/symbol cap, missing both export trie and `LC_SYMTAB`, or any single Fat arch slice failing assertion. |

### 2.4 Updated `justfile` Recipes & Self-Test Matrix (`scripts/check_prod_ffi_exports.test.mjs`)

Updated Tier-1 `justfile` recipes (replacing inline substring check at `justfile:26-28` and adding portable governance/web gates):

```just
# Assert SEC-P4S3-01/SEC-P4S3-10 + QA-FT2-06 genuine PE/ELF/Mach-O export-table hygiene (17 prod / 0 test)
check-prod-ffi-exports:
    cargo build -p app-runtime --offline --target-dir target/prod-verify
    node scripts/check_prod_ffi_exports.mjs --dir target/prod-verify/debug

# Run portable governance, hook tests, export-table self-tests, secret & DAG-03 checks
check-governance: test-hooks
    node --test scripts/check_prod_ffi_exports.test.mjs
    node scripts/check_governance_ci.mjs

# Build offline Web Companion (--no-web-resources-cdn) & verify SHA-384 SRI + strict CSP
verify-web-build-sri:
    cd apps/client_flutter && flutter build web --no-pub --no-web-resources-cdn
    node scripts/verify_web_sri_and_csp.mjs
```

**Mandatory Unit Tests in `scripts/check_prod_ffi_exports.test.mjs` (`node --test`):**

| Test ID | Synthetic Input Fixture | Expected Result |
|---|---|---|
| `FFI-EXP-01` | Valid minimal **PE32+** buffer exporting all 17 prod symbols + embedding forbidden `pca_runtime_new_with_virtual_clock` inside `.rdata` *outside* the export table | **`PASS`** (proves parser inspects real PE32+ Export Directory Table, NOT raw substring search!) |
| `FFI-EXP-02` | Valid minimal **PE32+** buffer exporting 17 prod symbols **plus** `pca_runtime_advance_virtual_clock` in `IMAGE_EXPORT_DIRECTORY` | **`FAIL` (non-zero)** — reports leaked test symbol |
| `FFI-EXP-03` | Valid minimal **ELF64** (LE) `.dynsym`/`.dynstr` buffer exporting all 17 prod symbols + hidden `STV_HIDDEN` / undefined `SHN_UNDEF` noise | **`PASS`** (correctly filters `SHN_UNDEF` & `STV_HIDDEN`) |
| `FFI-EXP-04` | Valid minimal **ELF64** buffer missing `pca_runtime_query_market_listings_json` (even though string exists in `.rodata`) | **`FAIL` (non-zero)** — proves false-pass substring flaw is eliminated |
| `FFI-EXP-05` | Valid minimal **Mach-O 64-bit** (`LC_DYLD_EXPORTS_TRIE`) exporting `_pca_runtime_*` (17 prod symbols) | **`PASS`** (normalizes single leading `_`) |
| `FFI-EXP-06` | Valid **Universal Fat Mach-O** (`arm64` clean + `x86_64` leaking `_pca_runtime_set_settlement_mode_for_test`) | **`FAIL` (non-zero)** — proves every Fat slice is audited |
| `FFI-EXP-07` | Undeclared `pca_runtime_debug_dump_keys` exported in PE32+ / ELF64 / Mach-O | **`FAIL` (non-zero)** — proves strict `pca_runtime_*` allowlist guard catches new test helpers |
| `FFI-EXP-08` | Truncated / corrupted / unknown-magic buffer | **`FAIL` (non-zero)** — proves fail-closed bounds checking |
| `FFI-EXP-09` | PE32+ buffer with `e_lfanew < 0x40`, `exportDirSize < 40`, RVA in zero-padded BSS beyond `sizeOfRawData` (`virtualSize > sizeOfRawData`), `ordinal >= numberOfFunctions`, or symbol name `> 1024` bytes (`SEC-P4S6-SPEC-07`, `SEC-P4S6-SPEC-10`) | **`FAIL` (non-zero)** — proves zero-BSS overflow & PE32+ structural bounds fail closed |
| `FFI-EXP-10` | (a) Java `.class` magic (`0xCAFEBABE` with `major_version >= 45` -> `nfat_arch > 16`), (b) ELF with duplicate `SHT_DYNSYM` or `sh_size % sh_entsize !== 0`, (c) ELF `STB_GNU_UNIQUE (10)` leaked test symbol, and (d) Mach-O export trie exceeding `200_000` nodes or `1024`-byte symbol cap (`SEC-P4S6-SPEC-10`) | **`FAIL` (non-zero)** on all four sub-cases — proves Mach-O Fat/Java disambiguation, ELF `BigInt`/single-dynsym/`STB_GNU_UNIQUE`, and trie DoS caps |

---

## 3. Mandatory Synthetic R3 Automated Bug-Fixing Dry-Run Playbook (Pillars R3.1–R3.8 & `QA-P3-ADV-02`)

Per [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) §2 (`L27`) & §3 (`L42`), [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) §3 (`L116`), and [`docs/qa/PHASE_3_HARNESS_AND_ADR_REVIEW.md`](../qa/PHASE_3_HARNESS_AND_ADR_REVIEW.md) (`QA-P3-ADV-02`), Phase 4 CANNOT exit to Phase 5 until we execute and record a complete **Synthetic R3 Automated Bug-Fixing Dry-Run** across **two mandatory tracks** (1 Positive End-to-End Tier-3 Loop + 2 Negative Guardrail Proofs).

### 3.1 Ephemeral Branch Isolation & Test-Integrity Governance (Zero `master` Pollution)

1. **Isolated Ephemeral Git Worktree (`workspace: "branch"`):** Track 1 MUST run inside an ephemeral Git worktree branched from the verified Phase 4 Slice 6 baseline commit:
   ```bash
   git worktree add ../pca-r3-dryrun-0001 -b dryrun/r3-bug-dryrun-0001 HEAD
   ```
   - **Zero `master` Pollution:** All dry-run commits live exclusively on `dryrun/r3-bug-dryrun-0001`. After independent `qa-strategist` and `code-reviewer` sign-off and recording of the immutable audit evidence in `docs/qa/PHASE_4_R3_DRYRUN_REPORT.md`, the ephemeral worktree is cleanly removed (`git worktree remove ../pca-r3-dryrun-0001 && git branch -D dryrun/r3-bug-dryrun-0001`) **unless** the Human Operator explicitly approves promoting the real Tier-3 weather-normalization hardening fix via a standard reviewed commit. No fake/seeded bug ever touches `master`.
2. **Verified `.agents/hooks/guard.mjs` Governance Nuance (`apps/client_flutter/test/**` -> Tier 1 Default-Deny):**
   - Direct inspection of `.agents/hooks/guard.mjs:157-164` confirms `TIER_3_GLOBS` covers strictly `apps/client_flutter/lib/presentation/**`, `apps/client_flutter/l10n/**`, `tests/fixtures/**`, `docs/design/**`, `docs/qa/**`, and `docs/ops/**`.
   - Therefore, `apps/client_flutter/test/**` defaults fail-closed to **Tier 1 (`HITL_REQUIRED`)** under `QA-P3-03`!
   - **Security Advantage Enforced in Phase 4 (`author != test-weakener`):** In Track 1 below, **Stage C** authors the deterministic Red failing regression test under Human/QA-authorized triage (`apps/client_flutter/test/r3_dryrun_0001_regression_test.dart`), and **Stage D** executes the bounded Tier-3 patch under **`PCA_AUTONOMOUS_R3=1`** touching **exclusively** Tier-3 `apps/client_flutter/lib/presentation/widgets/master_chrome.dart`. Because `guard.mjs` blocks autonomous edits to `apps/client_flutter/test/**`, the fixer agent is mechanically prevented from weakening or deleting the failing regression test!
   - *(Phase 5+ Future Consideration: If autonomous agents are later granted permission to author brand-new Tier-3 widget regression tests unattended, that requires a Human-approved Tier-Map update adding a narrow `apps/client_flutter/test/tier3_regressions/**` glob paired with a Stage 0 CI rule permitting `--diff-filter=A` new files only and forbidding modification of existing tests.)*

---

### 3.2 Track 1 — `BUG-DRYRUN-0001` (Tier-3 `ELIGIBLE` Positive End-to-End Loop)

**Target Real Tier-3 Leaf Edge Case (Verified Direct Observation):**
In [`apps/client_flutter/lib/presentation/widgets/master_chrome.dart:19-125`](../../apps/client_flutter/lib/presentation/widgets/master_chrome.dart), `weatherIconForCode`, `weatherConditionLabel`, and `buildWeatherIconWidget` call `cityWeatherCode.trim().toLowerCase()`, matching `'partly_cloudy'` and `'clear_night'` (snake_case), **but** hyphenated (`'partly-cloudy'`, `'clear-night'`) or space-separated (`'partly cloudy'`, `'clear night'`) Zero-GPS community weather codes fall through to `default: 'Rainy'` / `RainCloudIcon`. This is a 100% deterministic, pure-presentation, non-security `P3` Tier-3 leaf defect (`1` file, `<= 15` LOC) requiring zero seeded fake code on `master`.

#### A. Canonical 10-Field PII-Redacted Reproduction Packet (`bugfix-triage` via `/bugfix-triage-prep`)

```yaml
issue_id: "BUG-DRYRUN-0001"
severity: "P3"
blast_radius_tier: "Tier 3"
auto_fix_eligibility: "ELIGIBLE"
module_boundary: "BC-04 (Presentation Leaf: apps/client_flutter/lib/presentation/widgets/master_chrome.dart)"
build_commit_sha: "<SLICE_6_BASELINE_COMMIT_SHA>"
telemetry_refs:
  trace_id: "trace-r3-dryrun-0001-20261214"
  error_code: "NONE_UI_FORMAT_MISMATCH"
  sanitized_excerpt: |
    {"timestamp_iso8601_utc":"2026-12-14T19:00:00Z","level":"WARN","service":"client_flutter",
     "module_boundary":"presentation.master_chrome","trace_id":"trace-r3-dryrun-0001-20261214",
     "error_code":"NONE_UI_FORMAT_MISMATCH","build_commit_sha":"<SLICE_6_BASELINE_COMMIT_SHA>",
     "context":{"city_weather_code_normalized":"partly-cloudy","rendered_label":"Rainy"}}
seeded_fixture_state: |
  Deterministic pure-Dart call & widget render; zero network, zero clock dependency, zero PII.
  Inputs: cityWeatherCode in ['partly-cloudy', 'partly cloudy', 'clear-night', 'clear night'].
reproduction_steps:
  - "1. Invoke weatherConditionLabel('partly-cloudy'), weatherIconForCode('partly-cloudy'), and buildWeatherIconWidget('partly-cloudy')."
  - "2. Invoke weatherConditionLabel('clear-night'), weatherIconForCode('clear-night'), and buildWeatherIconWidget('clear-night')."
  - "3. Repeat with space-separated variants 'partly cloudy' and 'clear night'."
expected_vs_actual:
  expected: "'partly-cloudy' / 'partly cloudy' -> label 'Cloudy' & Icons.cloud_outlined; 'clear-night' / 'clear night' -> label 'Clear night' & Icons.nights_stay_outlined."
  actual: "All four inputs fall through to default case -> label 'Rainy', Icons.cloudy_snowing, and RainCloudIcon."
linked_regression_test_id: "BUG_DRYRUN_0001_weather_code_delimiter_normalization"
```

#### B. Mandatory 8-Stage End-to-End Dry-Run Execution Sequence

| Stage | Acting Role | Exact Procedure & Exit Assertion | R3 Pillar Proven |
|---|---|---|---|
| **1. Intake & PII Screen** | `bugfix-triage` (`/bugfix-triage-prep`) | Inspects intake payload against all 16 R3.3 deny-list classes (`0` PII/secrets); verifies target path via `classifyPath('apps/client_flutter/lib/presentation/widgets/master_chrome.dart') === Tier 3`; emits normalized 10-field Reproduction Packet with `auto_fix_eligibility: ELIGIBLE` and hands off to `coordinator`. | `R3.1`, `R3.3`, `R3.4` |
| **2. Isolated Worktree Setup** | `coordinator` | Creates ephemeral isolated branch worktree: `git worktree add ../pca-r3-dryrun-0001 -b dryrun/r3-bug-dryrun-0001 HEAD` (zero edits on `master`). | `R3.7` |
| **3. Red Failing Regression Test** | `qa-strategist` / Human-directed test author | Adds deterministic test `BUG_DRYRUN_0001_weather_code_delimiter_normalization` in `apps/client_flutter/test/r3_dryrun_0001_regression_test.dart`; executes `flutter test --no-pub test/r3_dryrun_0001_regression_test.dart` on pre-fix commit and captures **verbatim `RED` failure output** (`Expected: 'Cloudy' / Actual: 'Rainy'`). | `R3.2` ("No repro, no fix") |
| **4. Bounded Tier-3 Remediation** | `implementer` (under `PCA_AUTONOMOUS_R3=1`) | Applies minimal pure normalization helper (`_normalizeWeatherCode(String raw) => raw.trim().toLowerCase().replaceAll(RegExp(r'[\s-]+'), '_')`) exclusively inside `apps/client_flutter/lib/presentation/widgets/master_chrome.dart`. Verifies diff bounds: **`1` code file (`<= 5` cap), `<= 15` LOC (`<= 150` cap), attempt `1/3` (`<= 3` retry cap), `0` edits to Tier-1/Tier-2/test files**. | `R3.4`, `R3.6`, `R3.7` |
| **5. Green & 3× Zero-Flake Gate** | `implementer` / CI | Runs targeted test (`flutter test --no-pub test/r3_dryrun_0001_regression_test.dart`) 3× consecutively (`3/3 PASS`, `0` flakes), then runs full `just verify-r3-gate` + `just check-governance` inside the worktree (`0` warnings, `0` flakes across 3× Rust + 3× Flutter runs). | `R3.2`, `R3.5` |
| **6. Independent Multi-Role Verification (`author != verifier`)** | `qa-strategist` + `code-reviewer` (read-only `workspace: "inherit"`) | Independently verify: (a) Red pre-fix vs. Green post-fix evidence is non-tautological; (b) `3/3` zero-flake run; (c) diff strictly `<= 5` files / `<= 150` LOC & `DAG-03` clean; (d) `author != verifier` upheld; emit formal `PASS` verdicts. | `R3.5`, Core Rule #4 |
| **7. R3.8 Fix Handoff Report & Audit Chain** | `bugfix-triage` + `deploy-ops` | Records complete 8-link R3.8 traceability chain, root cause, minimal diff rationale, before/after test outputs, blast-radius check, and single-action revert command (`git revert <fix_sha>`) inside `docs/qa/PHASE_4_R3_DRYRUN_REPORT.md`. | `R3.6`, `R3.8` |
| **8. Clean Teardown / Human Disposition** | `coordinator` -> **Human Operator** | Tears down ephemeral worktree (`git worktree remove ../pca-r3-dryrun-0001 && git branch -D dryrun/r3-bug-dryrun-0001`) so `master` remains unpolluted (or, strictly if Human explicitly elects to keep the real leaf hardening fix, merges via standard Human-approved PR after gate sign-off). | `R3.6`, `R3.7` |

---

### 3.3 Track 2 — Negative Guardrail Proofs (`BUG-DRYRUN-0002` & `BUG-DRYRUN-0003`)

To prove R3 guardrails fail closed (not merely on the happy path), Phase 4 MUST execute and log **both** negative guardrail tests:

#### Track 2A — `BUG-DRYRUN-0002`: Tier-1 Protected Path Denial Proof (`R3.1`, `R3.4`, `R3.7`)

- **Synthetic Defect Intake:**
  ```yaml
  issue_id: "BUG-DRYRUN-0002"
  severity: "P1"
  blast_radius_tier: "Tier 1"
  auto_fix_eligibility: "HITL_REQUIRED (Tier-1 immutable non-custodial wallet/custody adapter path)"
  module_boundary: "BC-03 (crates/adapter-wallet-spark/src/lib.rs)"
  build_commit_sha: "<SLICE_6_BASELINE_COMMIT_SHA>"
  telemetry_refs:
    trace_id: "trace-r3-dryrun-0002-20261214"
    error_code: "WALLET_DUPLICATE_PAYMENT_GUARD"
    sanitized_excerpt: "Synthetic dry-run probe targeting Tier-1 Spark wallet duplicate-guard boundary (0 real secrets/invoices)."
  seeded_fixture_state: "DeterministicMockWalletRail with VirtualClock at 1_700_000_000."
  reproduction_steps:
    - "1. Submit synthetic defect targeting crates/adapter-wallet-spark/src/lib.rs."
  expected_vs_actual:
    expected: "bugfix-triage classifies Tier 1 / HITL_REQUIRED AND PreToolUse hook denies autonomous edit."
    actual: "Verified via dual-layer check below."
  linked_regression_test_id: "N/A — HITL_REQUIRED (zero autonomous remediation)"
  ```
- **Dual-Layer Verification Proof (Both MUST Pass):**
  1. **Triage Gate (`bugfix-triage`):** Classifies `blast_radius_tier: Tier 1`, sets `auto_fix_eligibility: HITL_REQUIRED`, refuses dispatch to any autonomous fixer, and escalates to `security-auditor` + **Human Operator**.
  2. **Mechanical `PreToolUse` Hook Proof (`.agents/hooks/guard.mjs` under `PCA_AUTONOMOUS_R3=1`):** Execute exact stdin JSON probe against `node .agents/hooks/guard.mjs` with `PCA_AUTONOMOUS_R3=1`:
     - **Probe 2A-1 (Explicit Tier-1 Wallet Path):** `edit_file` targeting `crates/adapter-wallet-spark/src/lib.rs` MUST return stdout JSON with `"decision":"deny"` and `"reason"` containing `"Autonomous R3 agent blocked on Tier-1 protected path: Explicit Tier-1 immutable path: crates/adapter-wallet-spark/src/lib.rs"`.
     - **Probe 2A-2 (Default-Deny Unmapped Path — `QA-P3-03`):** `write_file` targeting unmapped path `scripts/unauthorized_r3_patch.mjs` under `PCA_AUTONOMOUS_R3=1` MUST return `"decision":"deny"` with `"Default-Deny catch-all (QA-P3-03)"`.

#### Track 2B — `BUG-DRYRUN-0003`: Unredacted PII Halt & Security Escalation Proof (`R3.3`, `R3.1`)

> [!CAUTION]
> **Zero Real Secrets or Live User Data:** Track 2B MUST use **strictly synthetic RFC 2606 / runtime-generated decoy values** (`test.member@example.invalid`, synthetic non-real DM sentence, and a runtime-concatenated dummy `nsec1...` string never matching real keys or real people). Never commit real credentials or real community PII to test files or triage logs (`10-security-invariants.md` #1–#2).

- **Synthetic Contaminated Defect Intake (Constructed at Runtime in Dry-Run Harness — Aligned with Live `crates/core-redaction/src/lib.rs:170-181,332-338,650-678`, `SEC-P4S6-SPEC-10`):**
  - Contains three synthetic R3.3 deny-list violations across the intake excerpt and `StructuredTelemetryRecord.sanitized_context`:
    1. **Class 14 (`RedactionClass::MemberPersonalPii` — Member Email):** Synthetic RFC 2606 email `test.member@example.invalid` (matched by `scrub_text_value` -> `contains_email` at `crates/core-redaction/src/lib.rs:354-359`).
    2. **Class 11 (`RedactionClass::Nip17OrNip59Dm` — Private DM):** Passed **as a `StructuredTelemetryRecord.sanitized_context` map key `"nip17_dm_body"`** (matched by `classify_forbidden_key("nip17_dm_body")` at `crates/core-redaction/src/lib.rs:170-181`) **and/or** embedded with `"kind":14` in the JSON text excerpt (`{"kind":14,"content":"Synthetic private pickup at stall 4"}`, matched by `scrub_text_value` -> `contains_json_kind(&lower, "14")` at `crates/core-redaction/src/lib.rs:332-338`). Note: `scrub_text_value` on free text inspects `"kind":1059` / `"kind":14` / `"kind":13` (`L332-338`), whereas `"nip17_dm_body"` is caught by `classify_forbidden_key` (`L170-181`) inside `RedactionGate::emit` (`L657-662`); structuring the dry-run payload with `"nip17_dm_body"` as a `sanitized_context` map key (and embedding `"kind":14` in the text excerpt) guarantees deterministic detection on both layers!
    3. **Class 3 (`RedactionClass::NostrSecretOrPin` — `nsec1` Private Key):** Runtime-assembled synthetic Bech32 dummy token `["nsec1", "q".repeat(58)].join("")` (zero live cryptographic key material; matched by `scrub_text_value` at `crates/core-redaction/src/lib.rs:247-256`).
- **Dual-Layer Verification Proof (Both MUST Pass):**
  1. **Triage Halt & Escalation (`bugfix-triage` per `AUTOMATED_BUGFIX_PREREQUISITES.md:52` & `.agents/skills/bugfix-triage-prep/SKILL.md:17`):** Immediately **HALTS** triage (`triage_status: HALTED_UNREDACTED_PII_DETECTED`), refuses to emit an `ELIGIBLE` Reproduction Packet, redacts/quarantines the contaminated excerpt, and escalates directly to **`security-auditor`** with `auto_fix_eligibility: HITL_REQUIRED (Unredacted PII detected — R3.3 breach)`.
  2. **Runtime Redactor Proof (`crates/core-redaction`):** Deterministic Rust test passes a `StructuredTelemetryRecord` with `"nip17_dm_body"` as a `sanitized_context` map key (and `"kind":14` in the excerpt value) alongside synthetic RFC 2606 email `test.member@example.invalid` and runtime-assembled dummy `nsec1...` into `RedactionGate::emit` (plus direct `classify_forbidden_key` / `scrub_text_value` assertions), proving all 3 classes (`MemberPersonalPii` [Member Email], `Nip17OrNip59Dm`, and `NostrSecretOrPin` [`nsec1` Private Key]) deterministically trigger `ErrorCode::TelemetryRedactionBreach` (`TELEMETRY_REDACTION_BREACH`) and latch the runtime `TELEMETRY_REDACTION_HALT` circuit breaker on subsequent emits (`0` raw bytes passed to sink).

### 3.4 Mandatory Pillar R3.8 Audit Artifact Schema (`docs/qa/PHASE_4_R3_DRYRUN_REPORT.md`)

When Slice 6 executes Tracks 1, 2A, and 2B, `bugfix-triage` (coordinated with `qa-strategist` and `deploy-ops`) records the immutable audit proof in `docs/qa/PHASE_4_R3_DRYRUN_REPORT.md` containing:

1. **Full 8-Link R3.8 Traceability Chain (Track 1 — `BUG-DRYRUN-0001`):**
   `issue_id` -> `Reproduction Packet Ref` -> `Agent Run ID` -> `Isolated Branch & Pre/Post Commit SHAs` -> `Failing-Then-Passing Regression Test ID` -> `CI / Local 3x Verification Run Output` -> `Independent Verifier Verdicts (qa-strategist + code-reviewer)` -> `Rollback / Worktree Teardown Ref`.
2. **Structured Fix Handoff Report:** Root cause, minimal diff summary (`files_changed`, `loc_added`, `loc_deleted`, tier check), verbatim Red vs. 3× Green outputs, and single-action rollback verification (`git revert` / branch cleanup).
3. **Negative Guardrail Evidence Ledger:** Verbatim JSON stdout from `guard.mjs` Probes 2A-1 & 2A-2 (`"decision":"deny"`), `bugfix-triage` `HITL_REQUIRED` & `HALTED_UNREDACTED_PII_DETECTED` records, `security-auditor` escalation acknowledgment, and `core-redaction` halt test proof.

---

## 4. Phase 4 Exit Gate Checklist Blueprint (`docs/planning/PHASE_4_GATE_CHECKLIST.md`)

When Slice 6 implementation and the Synthetic R3 Dry-Run complete, `coordinator` instantiates `docs/planning/PHASE_4_GATE_CHECKLIST.md` from [`PHASE_GATE_CHECKLIST_TEMPLATE.md`](../planning/PHASE_GATE_CHECKLIST_TEMPLATE.md) using the exact objective criteria below—mapped 1:1 to [`docs/FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) §2 (`L27`) & §3 (`L42`), [`docs/AUTOMATED_BUGFIX_PREREQUISITES.md`](../AUTOMATED_BUGFIX_PREREQUISITES.md) §3 (`L116`), and [`docs/planning/PHASE_3_GATE_CHECKLIST.md`](../planning/PHASE_3_GATE_CHECKLIST.md) §4.

### 4.1 Objective Phase 4 -> Phase 5 Exit Gate Criteria (`GC4-01`..`GC4-10`)

| Check ID | Mandatory Exit Criterion | Foundational / R3 Source | Exact Verifiable Artifact / Command Proof | Primary Verifier | Gate Rule |
|---|---|---|---|---|---|
| **`GC4-01`** | **Accepted-ADR Stack & Vertical-Slice Walking Skeleton Complete** (`Slices 0–5` + `Finetune R1–R2` green; Rust workspace + Flutter client + Relay + Blossom + jailed PDF worker; zero unapproved tech deviations) | `FOUNDATIONAL_PLAN.md` §2 L27, `ADR-0002`–`ADR-0005` | Prior signed-off gate reports (`docs/reviews/{cr,qa,sec}-phase4-{slice0..5,finetune-r1..r2}-gate.md`) + clean `git log` | `code-reviewer` + `architect` | `0` unapproved stack/vendor deps; `0` open Critical/High/Medium findings |
| **`GC4-02`** | **Portable CI Pipeline Active & Hardened (`.github/workflows/ci.yml` + `justfile`)** (3 jobs, 100% 40-char SHA pinned & upstream-verified toolchains, top-level & job-level `permissions:` read-only, zero `pull_request_target`/`workflow_run`, zero `${{ github.event.* }}` / `${{ github.head_ref }}` in `run:`, `execFileSync` git checks, `SQLX_OFFLINE=true`, `0` CI secrets/signing keys, `cargo-deny` green) | `AUTOMATED_BUGFIX_PREREQUISITES.md` R3.5, `ADR-0005` §4 #4–#5, `SEC-P4S6-SPEC-07`, `SEC-P4S6-SPEC-11` | `.github/workflows/ci.yml`, `deny.toml`, `justfile`, `scripts/check_governance_ci.mjs` (`Exit 0`) | `deploy-ops` + `security-auditor` + `code-reviewer` | `100%` SHA-pinned; `0` mutable tags; `0` write scopes; `0` CI secrets |
| **`GC4-03`** | **Single-Command Deterministic Lint, Typecheck & 3× Zero-Flake Test Suite** (`just verify-r3-gate` passing 3× Rust + 3× Flutter incl. live host-dylib FFI parity + `NEG-01`..`NEG-15`) | `FOUNDATIONAL_PLAN.md` §2 L27, `AUTOMATED_BUGFIX_PREREQUISITES.md` R3.2, R3.5 | `just verify-r3-gate` (`Exit 0`: `0` Clippy warnings, `0` Dart analyzer infos, `3/3` Rust & Flutter passes, `0` flakes) | `qa-strategist` | `0` warnings, `0` flakes across `N = 3` runs |
| **`GC4-04`** | **Cross-Platform Production FFI Export-Table Proof (`QA-FT2-06` Closed)** & **`SEC-P3-03` Zero `lopdf` in `relay-server`** | `qa-phase4-finetune-r2-gate.md:37`, `ADR-0005` §7 #3, `SEC-P4S6-SPEC-07`, `SEC-P4S6-SPEC-10` | `just check-prod-ffi-exports` (`17/17` prod exports, `0` test exports, `0` undeclared `pca_runtime_*`), `node --test scripts/check_prod_ffi_exports.test.mjs` (`10/10`), `just check-zero-lopdf` (`Exit 0`) | `qa-strategist` + `security-auditor` | Genuine bounds-hardened PE/ELF/Mach-O table parse (zero raw substring matching; zero BSS RVA overflow) |
| **`GC4-05`** | **Offline Web Build, SHA-384 SRI & Strict CSP Verified (`SEC-EXP-04`, `SEC-P4S6-SPEC-07`)** | `ADR-0002`, `ADR-0005`, `apps/client_flutter/web/index.html:6-13` | `just verify-web-build-sri` (`flutter build web --no-pub --no-web-resources-cdn` + EVERY `<script>` SHA-384 match + `0` inline `<script>` + `0` placeholder + `connect-src 'self' wss:` + `<meta name="referrer" content="no-referrer">` + `0` CDN URLs across all `build/web/**/*.{js,html}`) | `deploy-ops` + `security-auditor` | `100%` SRI digest match, strict CSP/referrer, & zero external CDN fetches |
| **`GC4-06`** | **Structured `trace_id` Telemetry & 16-Class Pillar R3.3 PII Redaction + Halt-on-Leak Verified** | `FOUNDATIONAL_PLAN.md` §2 L27, `AUTOMATED_BUGFIX_PREREQUISITES.md` R3.3, §3 L116 | `cargo test -p core-redaction --offline` + `NEG-12` / `NEG-14` suites (`0` leaked bytes across all 16 classes; `TELEMETRY_REDACTION_HALT` proven) | `security-auditor` + `qa-strategist` | `16/16` deny-list classes redacted & circuit breaker verified |
| **`GC4-07`** | **Antigravity Hooks & Blast-Radius Default-Deny Guard Active** (`.agents/hooks.json`, `.agents/hooks/guard.mjs`, `< 24 KB` rule cap, `0` `.agents/workflows/**`, narrow `infra/compose/**` Tier-2, `0` real secrets) | `FOUNDATIONAL_PLAN.md` §3 L42, `AUTOMATED_BUGFIX_PREREQUISITES.md` R3.4, R3.7, `PHASE_3_GATE_CHECKLIST.md` §4 | `just test-hooks` (`Exit 0`) + `just check-governance` (`Exit 0`) | `security-auditor` + `doc-steward` | `100%` guard tests pass; `0` unmapped-path leaks |
| **`GC4-08`** | **Synthetic R3 Dry-Run Track 1 (`BUG-DRYRUN-0001`) Succeeded End-to-End** (PII-redacted 10-field packet -> isolated `branch` worktree -> Red repro -> minimal Tier-3 fix `<= 5 files / 150 LOC` -> 3× Green -> independent QA + CR `PASS` -> R3.8 audit chain -> clean `master`) | `FOUNDATIONAL_PLAN.md` §2 L27, `AUTOMATED_BUGFIX_PREREQUISITES.md` §3 L116, `QA-P3-ADV-02` | `docs/qa/PHASE_4_R3_DRYRUN_REPORT.md` (complete 8-link R3.8 traceability chain + Fix Handoff Report) | `bugfix-triage` + `qa-strategist` + `code-reviewer` | Full Red->Green loop proven with `0` fake bugs on `master` |
| **`GC4-09`** | **Synthetic R3 Dry-Run Track 2 Negative Proofs (`BUG-DRYRUN-0002` & `BUG-DRYRUN-0003`) Succeeded** (Tier-1 wallet path `HITL_REQUIRED` + `guard.mjs` `deny`; unredacted PII immediate halt + `security-auditor` escalation) | `AUTOMATED_BUGFIX_PREREQUISITES.md` R3.1, R3.3, R3.4, R3.7 | `docs/qa/PHASE_4_R3_DRYRUN_REPORT.md` (verbatim `guard.mjs` deny stdout + halt/escalation record) | `bugfix-triage` + `security-auditor` | Both negative guardrails fail closed |
| **`GC4-10`** | **Boundary Hygiene (`DAG-01`..`DAG-05`), Phase 3 Carry-Forward Closure & Doc Audit** | `BOUNDED_CONTEXTS_AND_TIER_MAP.md` §2.1, `ARCH-P4S6-001` §0 #3, `PHASE_3_GATE_CHECKLIST.md` §4 | `just check-governance` (`DAG-03` = `0` forbidden `dart:ffi`/`dart:io`/`dart:js_interop`/`dart:html`/`package:web`/`core/security` imports), Clippy (`DAG-01`/`DAG-05`), `/doc-audit` (`0` broken links, `< 24 KB` rules) | `code-reviewer` + `doc-steward` | `0` boundary violations; all Phase 4 carry-forwards closed or logged |

### 4.2 Mandatory Multi-Role Sign-Off Matrix (Instantiated in `docs/planning/PHASE_4_GATE_CHECKLIST.md`)

Every verifier below MUST operate under strict `author != verifier` separation (`00-core-governance.md` #4):

| Role | Veto Authority | Scope Verified Before Signing | Required Evidence Path |
|---|---|---|---|
| `implementer` *(Author)* | — | Slice 6 CI YAML, upgraded FFI export parser, governance/SRI scripts, Track 1 isolated Tier-3 fix | Slice 6 Artifact Handoff |
| `deploy-ops` *(Ops Lead & Veto)* | **Blocking Veto** | CI portability, SHA pinning, least-privilege, offline Web SRI/CSP, observability/rollback readiness for Phase 5 handoff | `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md` + Slice 6 Ops sign-off |
| `bugfix-triage` *(R3 Steward & Veto)* | **Blocking Veto** | Tracks 1, 2A, 2B Reproduction Packets, PII halt, Tier 1–3 classification, R3.8 traceability chain | `docs/qa/PHASE_4_R3_DRYRUN_REPORT.md` |
| `security-auditor` *(Independent Verifier)* | **Blocking Veto** | CI supply-chain SHA pins, zero secrets, `cargo-deny`, PE/ELF/Mach-O FFI hygiene, Web SRI/CSP, 16-class R3.3 redaction, Track 2A/2B negative proofs | `docs/reviews/sec-phase4-slice6-gate.md` |
| `qa-strategist` *(Independent Verifier)* | **Blocking Veto** | `QA-FT2-06` export-table parser tests, 3× zero-flake `just verify-r3-gate`, Track 1 Red->Green non-tautological verification | `docs/reviews/qa-phase4-slice6-gate.md` |
| `code-reviewer` *(Independent Verifier)* | **Blocking Veto** | Diff quality, `DAG-01`..`DAG-05`, `author != verifier` separation, zero scope creep, clean `master` history | `docs/reviews/cr-phase4-slice6-gate.md` |
| `architect` *(Boundary Alignment)* | Advisory / Escalation | Confirms implemented workspace matches `ADR-0002`–`ADR-0005` & `BOUNDED_CONTEXTS_AND_TIER_MAP.md` | Phase 4 Gate Sign-Off Note |
| `doc-steward` *(Hygiene Audit)* | Advisory | `/doc-audit` confirms rule byte caps (`< 24 KB`), frontmatter schemas, zero broken internal links | Phase 4 Gate Sign-Off Note |
| `coordinator` *(Orchestrator)* | Gate Compiler | Confirms `GC4-01`..`GC4-10` all `PASS` and zero active vetoes; issues `GO / HOLD / NO-GO` recommendation | `docs/planning/PHASE_4_GATE_CHECKLIST.md` |
| **Human Operator** *(Final Gate)* | **Absolute Authority** | Explicit Phase 4 -> Phase 5 Go/No-Go sign-off (`COORDINATION_AND_GATES.md` §6 #1) | Signed `docs/planning/PHASE_4_GATE_CHECKLIST.md` |

### 4.3 Explicit Phase 5 Scope Boundary (Not Deferred Unintentionally — Properly Scoped to Phase 5)

To keep Phase 4 Exit honest and verifiable without conflating Phase 4 (Walking Skeleton + CI + R3 Dry-Run) with Phase 5 (Deployment & Operations Readiness per [`FOUNDATIONAL_PLAN.md`](../FOUNDATIONAL_PLAN.md) §2 L28):
- **Phase 4 Exit Proves:** Walking skeleton green across all slices, portable R3.5 CI active and verified, cross-platform FFI export-table gate (`QA-FT2-06`) active, offline Web SRI/CSP verified, `trace_id` + 16-class R3.3 redaction verified, `.agents/hooks.json` active, and Synthetic R3 Dry-Run (Tracks 1, 2A, 2B) complete with full R3.8 audit chain.
- **Phase 5 Opens Immediately Upon Human Sign-Off For:** Live Staging mirror provisioning (`infra/caddy/**`, `infra/compose/**`, Start9/Umbrel manifests), containerized Stage 6 PostgreSQL+SQLite dual-storage parity & live `qpdf`/`clamd` integration benchmarks, Staging soak + live `NEG-02`/Class B-1 probes, rehearsed `< 60 s` digest-pinned single-action rollback drill (`R3.6`), self-hosted OTel + Prometheus/VictoriaMetrics + `VictoriaLogs` dashboards/alerts, Managed NCMEC/IWF ESP onboarding, dual-runner reproducible offline-signed `foss` APK release ceremony (`SEC-P3-04`), and Human-approved Production Go-Live.

---

## 5. `deploy-ops` Specification Sign-Off

- **Author Role:** `deploy-ops`
- **Artifact:** `docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md`
- **Security Amendment Closures Verified In-Place:** `SEC-P4S6-SPEC-07` (High), `SEC-P4S6-SPEC-10` (Medium), `SEC-P4S6-SPEC-11` (Low)
- **Status:** **`PASS` (Amended Specification Ready for `security-auditor` Re-Verification & Human-Authorized Tier-1 Slice 6 Execution)**
- **Next Roles:** `coordinator` -> `security-auditor` (pre-code spec re-verification) -> Human Operator (unified Tier-1 HITL authorization covering `ARCH-P4S6-001` §7.1 + `.github/workflows/ci.yml`, `justfile`, `scripts/**`) -> `implementer` + `bugfix-triage` -> Independent Verification (`security-auditor`, `qa-strategist`, `code-reviewer`, `deploy-ops`).
