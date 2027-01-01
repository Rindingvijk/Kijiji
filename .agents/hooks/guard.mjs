#!/usr/bin/env node
/**
 * Project_Communty_App — Cross-Platform Antigravity Lifecycle Hook Guard (Phase 4+)
 * Enforces:
 *   - BOUNDED_CONTEXTS_AND_TIER_MAP.md §4 (Blast-Radius Tiers 1–3, Default-Deny -> Tier 1)
 *   - sec-phase3-gate.md §(d).1 (Narrow Tier-2 infra/compose/** so new infra/<sec>/** -> Tier 1)
 *   - SEC-P4S0-03 / CR-S0-01: Case-insensitive NTFS/APFS-safe path matching + fail-closed parse error
 *   - SEC-P4S0-08: Zero blanket tests/** real-secret exemptions
 *   - 10-security-invariants.md #1 (Zero real secret/key literals written to repo)
 *   - 60-antigravity-hygiene.md (Zero deprecated .agents/workflows/**, < 24,000 B rule cap)
 *
 * Strictly emits Antigravity protojson camelCase responses on stdout and exits 0.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const RULE_BYTE_CAP = 24_000;

/** Normalize a file path to forward-slash workspace-relative form (or null if outside workspace). */
export function toWorkspaceRelative(filePath, workspaceRoot) {
  if (!filePath || typeof filePath !== "string") return null;
  const normRoot = path.resolve(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "");
  const normFile = path.resolve(workspaceRoot, filePath).replace(/\\/g, "/");
  const lowerRoot = normRoot.toLowerCase();
  const lowerFile = normFile.toLowerCase();
  if (lowerFile === lowerRoot) return "";
  if (!lowerFile.startsWith(`${lowerRoot}/`)) return null;
  return normFile.slice(normRoot.length + 1);
}

/**
 * Compile a simplified glob pattern supporting `**`, `*`, and `{a,b,c}` brace groups
 * into a case-insensitive RegExp (defeating Windows NTFS / macOS APFS case-variant bypasses).
 */
export function globToRegExp(glob) {
  const expandBraces = (pattern) => {
    const match = pattern.match(/\{([^{}]+)\}/);
    if (!match) return [pattern];
    const [full, body] = match;
    const prefix = pattern.slice(0, match.index);
    const suffix = pattern.slice(match.index + full.length);
    return body.split(",").flatMap((alt) => expandBraces(`${prefix}${alt}${suffix}`));
  };

  const singleToRegex = (pattern) => {
    let out = "^";
    for (let i = 0; i < pattern.length; i++) {
      const ch = pattern[i];
      if (ch === "*") {
        if (pattern[i + 1] === "*") {
          if (pattern[i + 2] === "/") {
            out += "(?:.*/)?";
            i += 2;
          } else {
            out += ".*";
            i += 1;
          }
        } else {
          out += "[^/]*";
        }
      } else if (/[.+?^$()|[\]\\]/.test(ch)) {
        out += `\\${ch}`;
      } else {
        out += ch;
      }
    }
    out += "$";
    return out;
  };

  const alts = expandBraces(glob).map(singleToRegex);
  return new RegExp(alts.join("|"), "i");
}

// Explicit Tier-1 immutable globs per BOUNDED_CONTEXTS_AND_TIER_MAP.md §4 & ADR-0006 §6.3 & ADR-0008 (evaluated BEFORE Tier 2/3)
const TIER_1_EXPLICIT_GLOBS = [
  "AGENTS.md",
  "GEMINI.md",
  "LICENSE",
  ".gitattributes",
  ".agents/rules/**",
  ".agents/agents/**",
  ".agents/skills/**",
  ".agents/hooks.json",
  ".agents/hooks/**",
  ".ci/**",
  ".github/workflows/**",
  "**/Cargo.toml",
  "Cargo.toml",
  "Cargo.lock",
  "deny.toml",
  "clippy.toml",
  "**/clippy.toml",
  "**/pubspec.yaml",
  "pubspec.yaml",
  "**/pubspec.lock",
  "pubspec.lock",
  "justfile",
  "scripts/**",
  "crates/core-types/**",
  "crates/core-ports/**",
  "crates/core-protocol-engine/**",
  "crates/core-redaction/**",
  "crates/core-custody/**",
  "crates/adapter-wallet-spark/**",
  "crates/adapter-merchant-delegation/**",
  "crates/adapter-admission/**",
  "crates/adapter-moderation/**",
  "crates/adapter-relay-policy/**",
  "crates/adapter-blossom-security/**",
  "crates/adapter-push-allowlist/**",
  "crates/adapter-ai-firewall/**",
  "crates/tools-sandbox/**",
  "crates/app-runtime/src/lib.rs",
  "crates/app-runtime/src/ffi_cabi.rs",
  "crates/app-runtime/src/security/**",
  "migrations/**",
  "services/pdf-sanitizer-worker/**",
  "services/relay-server/src/db.rs",
  "services/relay-server/src/startup_preflight.rs",
  "services/relay-server/src/tombstone_ledger.rs",
  "services/relay-server/src/sovereign_export.rs",
  "services/relay-server/src/live_revocation.rs",
  "services/relay-server/src/auth_nip98.rs",
  "services/relay-server/src/admin_api/**",
  "services/scan-worker/src/quarantine_gate.rs",
  "apps/admin_web/**",
  "apps/client_flutter/android/**/security/**",
  "apps/client_flutter/android/app/build.gradle.kts",
  "apps/client_flutter/android/app/src/main/AndroidManifest.xml",
  "apps/client_flutter/android/app/src/main/res/xml/network_security_config.xml",
  "apps/client_flutter/ios/**",
  "apps/client_flutter/ios/**/Security/**",
  "apps/client_flutter/{linux,macos,windows}/**/security/**",
  "apps/client_flutter/macos/**/Security/**",
  "apps/client_flutter/web/**",
  "apps/client_flutter/lib/core/security/**",
  "tests/neg_suites/**",
  "infra/{caddy,pdf-sandbox,seccomp}/**",
  "infra/compose/otel-collector.yaml",
  "infra/start9/**",
  "infra/umbrel/**",
  "docs-site/scripts/**",
  "design/tools/**",
  "design/**/tools/**",
  "design/**/*.{ps1,psm1,psd1,js,mjs,cjs,sh,bash,bat,cmd,py}",
  "docs/security/**",
  "docs/adr/ADR-*.md",
];

// Explicit Tier-2 globs (narrow infra/compose/** per sec-phase3-gate.md §(d).1 + ADR-0006 §6.3)
const TIER_2_GLOBS = [
  "crates/adapter-relay-sync/**",
  "crates/adapter-blossom-cache/**",
  "crates/adapter-classroom-sync/**",
  "crates/adapter-directory-cache/**",
  "crates/adapter-exchange-rates/**",
  "crates/adapter-push-coalesce/**",
  "crates/adapter-local-index/**",
  "crates/adapter-ai-assistant/**",
  "crates/adapter-receipt-printer/**",
  "crates/test-doubles/**",
  "crates/app-runtime/src/queries/**",
  "services/relay-server/src/ws_transport/**",
  "services/push-bridge/**",
  "services/scan-worker/src/queue/**",
  "services/rate-aggregator/**",
  "apps/client_flutter/lib/application/**",
  "apps/client_flutter/lib/application/receipt_printer/**",
  "apps/client_flutter/lib/features/workshop/**",
  "infra/compose/**",
];

// Explicit Tier-3 isolated leaf globs (incl. ADR-0006 §6.3 docs-site content)
const TIER_3_GLOBS = [
  "apps/client_flutter/lib/presentation/**",
  "apps/client_flutter/l10n/**",
  "apps/client_flutter/assets/**",
  "design/**",
  "tests/fixtures/**",
  "docs/design/**",
  "docs/qa/**",
  "docs/ops/**",
  "docs-site/content/**",
];

const TIER_1_REGEXES = TIER_1_EXPLICIT_GLOBS.map(globToRegExp);
const TIER_2_REGEXES = TIER_2_GLOBS.map(globToRegExp);
const TIER_3_REGEXES = TIER_3_GLOBS.map(globToRegExp);

/**
 * Classify a workspace-relative POSIX path into Tier 1, Tier 2, or Tier 3.
 * Enforces QA-P3-03 Default-Deny: ANY unmapped path defaults automatically to Tier 1.
 */
export function classifyPath(relPath) {
  if (!relPath || typeof relPath !== "string") {
    return { tier: 1, reason: "Unmapped/invalid path defaults to Tier 1 (Default-Deny)" };
  }
  const normalized = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  if (TIER_1_REGEXES.some((re) => re.test(normalized))) {
    return { tier: 1, reason: `Explicit Tier-1 immutable path: ${normalized}` };
  }
  if (TIER_2_REGEXES.some((re) => re.test(normalized))) {
    return { tier: 2, reason: `Tier-2 core domain/adapter path: ${normalized}` };
  }
  if (TIER_3_REGEXES.some((re) => re.test(normalized))) {
    return { tier: 3, reason: `Tier-3 isolated leaf path: ${normalized}` };
  }
  return {
    tier: 1,
    reason: `Default-Deny catch-all (QA-P3-03): unmapped path "${normalized}" defaults to Tier 1 (HITL_REQUIRED)`,
  };
}

/** Secret literal patterns strictly forbidden across ALL workspace files (SEC-P4S0-08, zero blanket test exemptions). */
const FORBIDDEN_SECRET_PATTERNS = [
  { name: "Google API Key", re: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
  { name: "Google OAuth/Stitch Token", re: /\bAQ\.Ab8[0-9A-Za-z\-_]{20,}\b/ },
  { name: "AWS Access Key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "GitHub PAT", re: /\bgh[pousr]_[0-9A-Za-z]{30,}\b/ },
  { name: "Private Key PEM", re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
];

/** Destructive shell patterns blocked unconditionally across all sessions. */
const DESTRUCTIVE_SHELL_PATTERNS = [
  { name: "Root or drive recursive deletion", re: /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/|~|\*|[a-zA-Z]:\\)/i },
  { name: "PowerShell root recursive deletion", re: /\bRemove-Item\b.*-Recurse.*(?:\/|[a-zA-Z]:\\(?:Windows|Users|Program))/i },
  { name: "Force push to protected branch", re: /\bgit\s+push\b[^\n]*(?:--force|-f)\b[^\n]*\b(?:main|master)\b/i },
  { name: "Destructive SQL database drop", re: /\bDROP\s+DATABASE\b/i },
];

/** Check if text contains a forbidden real cloud/PEM secret literal (zero blanket tests/** exemption). */
export function detectRealSecretLiteral(content) {
  if (!content || typeof content !== "string") return null;
  for (const pat of FORBIDDEN_SECRET_PATTERNS) {
    if (pat.re.test(content)) return pat.name;
  }
  return null;
}

function isRuleOrEntrypoint(rel) {
  const lower = rel.toLowerCase();
  return (
    lower === "agents.md" ||
    lower === "gemini.md" ||
    /^\.agents\/rules\/[^/]+\.md$/i.test(lower)
  );
}

export function evaluateHookPayload(payload, env = process.env) {
  const eventName = payload?.hookEventName || "";
  const workspaceRoot = payload?.workspacePaths?.[0] || payload?.cwd || process.cwd();

  if (eventName === "SessionStart") {
    return {
      injectSteps: [
        {
          systemMessage: {
            systemMessage:
              "Phase 5 Active (Phases 0–4 & ADR-0001..ADR-0008 Signed Off; Tier-1 HITL & Prod Go-Live Human-gated). Blast-Radius Default-Deny guard enabled (unmapped paths -> Tier 1 HITL_REQUIRED; zero deprecated .agents/workflows/**; <24KB rule cap; zero real secrets).",
          },
        },
      ],
    };
  }

  if (eventName === "PreToolUse") {
    const toolName = (payload?.toolCall?.name || "").toLowerCase();
    const args = payload?.toolCall?.args || {};

    if (toolName === "run_command") {
      const cmd = String(args.CommandLine || args.command || "");
      for (const pat of DESTRUCTIVE_SHELL_PATTERNS) {
        if (pat.re.test(cmd)) {
          return {
            decision: "deny",
            reason: `Blocked destructive shell command (${pat.name}) per HOOKS_AND_SANDBOX_BLUEPRINT.md §3.`,
          };
        }
      }
      return { decision: "allow" };
    }

    if (toolName === "write_file" || toolName === "edit_file") {
      const targetPath = String(args.Path || args.path || "");
      const rel = toWorkspaceRelative(targetPath, workspaceRoot);

      // Only govern paths inside the repository workspace (allow conversation artifacts dir)
      if (rel === null) {
        return { decision: "allow" };
      }

      // 1. Hard-block deprecated .agents/workflows/ unconditionally (case-insensitive for NTFS/APFS)
      if (/^(?:\.agents|_agents)\/workflows(?:\/|$)/i.test(rel)) {
        return {
          decision: "deny",
          reason:
            "Deprecated .agents/workflows/** is strictly forbidden (use .agents/skills/<name>/SKILL.md per AGENTS.md).",
        };
      }

      // 2. Hard-block writing real secret literals into repo files (no blanket tests/** exemption)
      const newContent = String(args.Content ?? args.Replacement ?? "");
      const leakedSecret = detectRealSecretLiteral(newContent);
      if (leakedSecret) {
        return {
          decision: "deny",
          reason: `Blocked potential real secret literal (${leakedSecret}) in ${rel} per 10-security-invariants.md #1. Use <REDACTED_SECRET>.`,
        };
      }

      // 3. Enforce < 24,000 byte cap on AGENTS.md, GEMINI.md, and .agents/rules/*.md (write_file + edit_file)
      if (isRuleOrEntrypoint(rel)) {
        let projectedBytes = Buffer.byteLength(newContent, "utf8");
        if (toolName === "edit_file") {
          try {
            const full = path.resolve(workspaceRoot, rel);
            const current = fs.readFileSync(full, "utf8");
            const target = String(args.Target ?? "");
            if (target && current.includes(target)) {
              projectedBytes = Buffer.byteLength(current.split(target).join(newContent), "utf8");
            }
          } catch {
            // Fall back to replacement length if file unreadable
          }
        }
        if (projectedBytes >= RULE_BYTE_CAP) {
          return {
            decision: "deny",
            reason: `Rule file ${rel} (${projectedBytes} bytes) meets or exceeds Antigravity's ${RULE_BYTE_CAP}-byte cap.`,
          };
        }
      }

      // 4. Blast-Radius Tier 1 Default-Deny enforcement for autonomous R3 runs (or strict ask mode)
      const classification = classifyPath(rel);
      const isAutonomousR3 =
        env.PCA_AUTONOMOUS_R3 === "1" || env.PCA_BLAST_RADIUS_MODE === "autonomous";
      const enforceAsk = env.PCA_ENFORCE_TIER1_ASK === "1";

      if (classification.tier === 1) {
        if (isAutonomousR3) {
          return {
            decision: "deny",
            reason: `Autonomous R3 agent blocked on Tier-1 protected path: ${classification.reason}`,
          };
        }
        if (enforceAsk) {
          return {
            decision: "force_ask",
            reason: `Human confirmation required for Tier-1 path: ${classification.reason}`,
          };
        }
      }

      return { decision: "allow" };
    }

    return { decision: "allow" };
  }

  if (eventName === "PostToolUse") {
    const toolName = (payload?.toolCall?.name || "").toLowerCase();
    const args = payload?.toolCall?.args || {};
    if (toolName === "write_file" || toolName === "edit_file") {
      const targetPath = String(args.Path || args.path || "");
      const rel = toWorkspaceRelative(targetPath, workspaceRoot);
      if (rel && isRuleOrEntrypoint(rel)) {
        try {
          const full = path.resolve(workspaceRoot, rel);
          const stat = fs.statSync(full);
          if (stat.size >= RULE_BYTE_CAP) {
            return {
              overwriteResult: `WARNING: Rule file ${rel} is ${stat.size} bytes (>= ${RULE_BYTE_CAP}-byte Antigravity cap). Trim immediately.`,
            };
          }
        } catch {
          // Non-fatal in PostToolUse
        }
      }
    }
    return {};
  }

  return {};
}

/** Fail-closed stdin JSON parser wrapper (`SEC-P4S0-03`). */
export function handleRawStdin(raw, env = process.env) {
  if (!raw || !raw.trim()) {
    return {};
  }
  try {
    const payload = JSON.parse(raw);
    return evaluateHookPayload(payload, env);
  } catch {
    return {
      decision: "deny",
      reason: "Hook guard failed closed on malformed JSON payload.",
    };
  }
}

// CLI entrypoint when invoked by Antigravity hooks.json (`fileURLToPath` safe across OSes)
const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMain) {
  let raw = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => {
    raw += chunk;
  });
  process.stdin.on("end", () => {
    const result = handleRawStdin(raw, process.env);
    process.stdout.write(`${JSON.stringify(result)}\n`);
    process.exit(0);
  });
}
