import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { classifyPath, evaluateHookPayload, handleRawStdin } from "./guard.mjs";

const ROOT = path.resolve(process.cwd()).replace(/\\/g, "/");

test("Tier-1 explicit paths, case-variant NTFS protection & Default-Deny unmapped paths", () => {
  const tier1Paths = [
    "AGENTS.md",
    "agents.md",
    "GEMINI.md",
    ".agents/rules/00-core-governance.md",
    ".agents/agents/implementer.md",
    ".agents/skills/security-review/SKILL.md",
    ".agents/hooks.json",
    ".agents/hooks/guard.mjs",
    "Cargo.toml",
    "cargo.toml",
    "Cargo.lock",
    "deny.toml",
    "clippy.toml",
    "crates/core-custody/clippy.toml",
    "crates/test-doubles/CLIPPY.TOML",
    "justfile",
    "crates/core-types/Cargo.toml",
    // SEC-P4S0-03 / CR-S0-01 regression: lowercase cargo.toml inside Tier-2 crate MUST stay Tier 1!
    "crates/test-doubles/cargo.toml",
    "crates/adapter-ai-assistant/CARGO.TOML",
    "crates/core-protocol-engine/src/lib.rs",
    "crates/core-redaction/src/lib.rs",
    "crates/adapter-push-allowlist/src/lib.rs",
    "crates/tools-sandbox/src/lib.rs",
    "crates/app-runtime/src/lib.rs",
    "crates/app-runtime/src/ffi_cabi.rs",
    "services/pdf-sanitizer-worker/src/main.rs",
    "apps/client_flutter/pubspec.yaml",
    "apps/client_flutter/PUBSPEC.YAML",
    "apps/client_flutter/web/index.html",
    "apps/client_flutter/windows/runner/security/cred.cpp",
    "apps/client_flutter/macos/Runner/Security/keychain.swift",
    "infra/caddy/Caddyfile",
    "infra/pdf-sandbox/Dockerfile",
    "infra/seccomp/pdf-worker.json",
    "infra/new-vault-service/config.yaml",
    "unknown-new-root-dir/foo.rs",
  ];

  for (const p of tier1Paths) {
    const res = classifyPath(p);
    assert.equal(res.tier, 1, `Expected Tier 1 for ${p}, got Tier ${res.tier} (${res.reason})`);
  }
});

test("Tier-2 narrow paths (including infra/compose/** only)", () => {
  const tier2Paths = [
    "crates/adapter-relay-sync/src/lib.rs",
    "crates/test-doubles/src/lib.rs",
    "crates/app-runtime/src/queries/home.rs",
    "services/push-bridge/src/main.rs",
    "apps/client_flutter/lib/application/facade.dart",
    "apps/client_flutter/lib/features/workshop/tools_screen.dart",
    "infra/compose/docker-compose.byor.yml",
  ];
  for (const p of tier2Paths) {
    const res = classifyPath(p);
    assert.equal(res.tier, 2, `Expected Tier 2 for ${p}, got Tier ${res.tier}`);
  }
});

test("Tier-3 isolated leaf paths", () => {
  const tier3Paths = [
    "apps/client_flutter/lib/presentation/home_screen.dart",
    "apps/client_flutter/l10n/app_ur.arb",
    "tests/fixtures/synthetic_directory.json",
    "docs/design/PHASE_1_UX_AND_FLOWS.md",
  ];
  for (const p of tier3Paths) {
    const res = classifyPath(p);
    assert.equal(res.tier, 3, `Expected Tier 3 for ${p}, got Tier ${res.tier}`);
  }
});

test("Autonomous R3 denies Tier-1/case-variant/unmapped; PCA_ENFORCE_TIER1_ASK asks", () => {
  const autoEnv = { PCA_AUTONOMOUS_R3: "1" };

  const blockedCase = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "edit_file",
        args: { Path: `${ROOT}/crates/test-doubles/cargo.toml`, Replacement: "x" },
      },
    },
    autoEnv
  );
  assert.equal(blockedCase.decision, "deny");

  const blockedUnmapped = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "write_file",
        args: { Path: `${ROOT}/infra/brand-new-firewall/rules.conf`, Content: "allow" },
      },
    },
    autoEnv
  );
  assert.equal(blockedUnmapped.decision, "deny");

  const askMode = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "edit_file",
        args: { Path: `${ROOT}/Cargo.toml`, Replacement: "x" },
      },
    },
    { PCA_ENFORCE_TIER1_ASK: "1" }
  );
  assert.equal(askMode.decision, "force_ask");

  const allowedLeaf = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "edit_file",
        args: {
          Path: `${ROOT}/apps/client_flutter/lib/presentation/home_screen.dart`,
          Replacement: "// ok",
        },
      },
    },
    autoEnv
  );
  assert.equal(allowedLeaf.decision, "allow");
});

test("Blocks workflows case-variants, real secrets even in tests/fixtures, rule >24KB, destructive shell & malformed JSON", () => {
  // Case-variant deprecated workflows
  const wf = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "write_file",
        args: { Path: `${ROOT}/.agents/Workflows/old.md`, Content: "deprecated" },
      },
    },
    {}
  );
  assert.equal(wf.decision, "deny");

  // SEC-P4S0-08: real AWS/Google secret blocked even under tests/fixtures/**
  const fakeAwsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  const leakedInFixtures = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "write_file",
        args: { Path: `${ROOT}/tests/fixtures/bad.json`, Content: `{"k":"${fakeAwsKey}"}` },
      },
    },
    {}
  );
  assert.equal(leakedInFixtures.decision, "deny");

  // Case-variant rule cap >= 24KB
  const bigRule = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "write_file",
        args: { Path: `${ROOT}/agents.md`, Content: "a".repeat(24_001) },
      },
    },
    {}
  );
  assert.equal(bigRule.decision, "deny");

  // Destructive shell blocked
  const rmCmd = evaluateHookPayload(
    {
      hookEventName: "PreToolUse",
      workspacePaths: [ROOT],
      toolCall: {
        name: "run_command",
        args: { CommandLine: "git push --force origin master" },
      },
    },
    {}
  );
  assert.equal(rmCmd.decision, "deny");

  // SessionStart returns valid injectSteps
  const start = evaluateHookPayload({ hookEventName: "SessionStart", workspacePaths: [ROOT] }, {});
  assert.ok(Array.isArray(start.injectSteps) && start.injectSteps.length === 1);

  // SEC-P4S0-03: Malformed JSON fails closed with deny
  const malformed = handleRawStdin("{bad-json", {});
  assert.equal(malformed.decision, "deny");
});

test("SessionStart emits Phase 5 Active banner with HITL/Go-Live guard summary", () => {
  const start = evaluateHookPayload({ hookEventName: "SessionStart", workspacePaths: [ROOT] }, {});
  assert.ok(Array.isArray(start.injectSteps) && start.injectSteps.length === 1);
  const msg = start.injectSteps[0]?.systemMessage?.systemMessage;
  assert.equal(typeof msg, "string");
  assert.match(
    msg,
    /^Phase 5 Active \(Phases 0–4 & ADR-0001\.\.ADR-0005 Signed Off; Tier-1 HITL & Prod Go-Live Human-gated\)\./
  );
  assert.match(msg, /Blast-Radius Default-Deny guard enabled/);
  assert.doesNotMatch(msg, /\bPhase 4 Active\b/);
});

test("SEC-P5S2-SPEC-06: services/relay-server/src/db.rs (+ NTFS case variant) is Explicit Tier-1 and denied under PCA_AUTONOMOUS_R3=1", () => {
  for (const rel of ["services/relay-server/src/db.rs", "SERVICES/RELAY-SERVER/SRC/DB.RS"]) {
    const cls = classifyPath(rel);
    assert.equal(cls.tier, 1, `Expected Tier 1 for ${rel}`);
    assert.match(
      cls.reason,
      /^Explicit Tier-1 immutable path:/,
      `Expected Explicit Tier-1 classification (not Default-Deny) for ${rel}, got: ${cls.reason}`
    );
    assert.doesNotMatch(cls.reason, /Default-Deny/i);

    const denied = evaluateHookPayload(
      {
        hookEventName: "PreToolUse",
        workspacePaths: [ROOT],
        toolCall: {
          name: "edit_file",
          args: { Path: `${ROOT}/${rel}`, Replacement: "// blocked" },
        },
      },
      { PCA_AUTONOMOUS_R3: "1" }
    );
    assert.equal(denied.decision, "deny");
    assert.match(denied.reason, /Explicit Tier-1 immutable path:/);
  }
});
