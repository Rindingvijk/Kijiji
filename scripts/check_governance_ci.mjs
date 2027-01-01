#!/usr/bin/env node
/**
 * Project_Communty_App — Portable CI Governance, Secret Hygiene, DAG-03 & Supply-Chain Auditor
 * Enforces docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md §1.4 A & SEC-P4S6-SPEC-07.
 *
 * Zero-dependency Node.js ESM script runnable identically on GitHub Actions, Forgejo/Gitea,
 * Woodpecker CI, or local sandboxes (`just check-governance`).
 */

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { classifyPath, detectRealSecretLiteral } from "../.agents/hooks/guard.mjs";

const RULE_BYTE_CAP = 24_000;
const SHA40_RE = /^[0-9a-f]{40}$/;
const PINNED_USES_RE = /^\s*-?\s*uses:\s+[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}(\s+#.*)?$/;
const FORBIDDEN_WORKFLOW_SECRET_RE = /\bsecrets(?:\.[A-Za-z0-9_]+|\s*\[)/i;
const VALID_PERM_TOKEN_RE = /^[A-Za-z0-9_-]+$/;
const VALID_RULE_TRIGGERS = new Set(["always_on", "model_decision", "glob"]);

const FORBIDDEN_DAG03_MATCHERS = [
  { label: "dart:ffi", match: (uri) => uri === "dart:ffi" },
  { label: "package:ffi", match: (uri) => uri === "package:ffi" || uri.startsWith("package:ffi/") },
  { label: "dart:io", match: (uri) => uri === "dart:io" },
  { label: "dart:js_interop", match: (uri) => uri === "dart:js_interop" },
  { label: "dart:html", match: (uri) => uri === "dart:html" },
  { label: "package:web", match: (uri) => uri === "package:web" || uri.startsWith("package:web/") },
  { label: "core/security", match: (uri) => /(?:^|\/)core\/security(?:\/|$)/i.test(uri) },
  {
    label: "rust_ffi_runtime_facade",
    match: (uri) => /(?:^|\/)rust_ffi_runtime_facade(?:\.dart)?$/i.test(uri),
  },
];

function walkFiles(dirPath, out = []) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function toPosixRel(fullPath, repoRoot) {
  return path.relative(repoRoot, fullPath).replace(/\\/g, "/");
}

/** Check 1: Zero deprecated .agents/workflows/** or _agents/workflows/** (case-insensitive). */
export function checkNoDeprecatedWorkflows(repoRoot) {
  const errors = [];
  for (const base of [".agents", "_agents"]) {
    const dir = path.join(repoRoot, base);
    if (!fs.existsSync(dir)) continue;
    const visit = (curr) => {
      for (const entry of fs.readdirSync(curr, { withFileTypes: true })) {
        const full = path.join(curr, entry.name);
        const rel = toPosixRel(full, repoRoot);
        if (entry.name.toLowerCase() === "workflows") {
          errors.push(`Deprecated Antigravity workflows path forbidden: ${rel}`);
          continue;
        }
        if (entry.isDirectory()) {
          visit(full);
        }
      }
    };
    visit(dir);
  }
  return { ok: errors.length === 0, errors };
}

/** Check 2: AGENTS.md, GEMINI.md, and .agents/rules/*.md < 24,000 B + valid YAML trigger frontmatter. */
export function checkRuleCapsAndFrontmatter(repoRoot) {
  const errors = [];
  const checked = [];

  for (const rootFile of ["AGENTS.md", "GEMINI.md"]) {
    const full = path.join(repoRoot, rootFile);
    if (!fs.existsSync(full)) {
      errors.push(`Missing required entrypoint rule file: ${rootFile}`);
      continue;
    }
    const bytes = fs.statSync(full).size;
    checked.push({ file: rootFile, bytes });
    if (bytes >= RULE_BYTE_CAP) {
      errors.push(`${rootFile} (${bytes} B) meets or exceeds Antigravity ${RULE_BYTE_CAP}-byte cap`);
    }
  }

  const rulesDir = path.join(repoRoot, ".agents", "rules");
  if (!fs.existsSync(rulesDir)) {
    errors.push("Missing required .agents/rules directory");
    return { ok: false, checked, errors };
  }

  const ruleFiles = fs
    .readdirSync(rulesDir, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.toLowerCase().endsWith(".md"))
    .map((e) => path.join(rulesDir, e.name))
    .sort();

  if (ruleFiles.length === 0) {
    errors.push("No .md rule files found in .agents/rules/");
  }

  for (const full of ruleFiles) {
    const rel = toPosixRel(full, repoRoot);
    const raw = fs.readFileSync(full);
    const bytes = raw.length;
    checked.push({ file: rel, bytes });
    if (bytes >= RULE_BYTE_CAP) {
      errors.push(`${rel} (${bytes} B) meets or exceeds Antigravity ${RULE_BYTE_CAP}-byte cap`);
    }

    const text = raw.toString("utf8").replace(/^\uFEFF/, "");
    const fmMatch = text.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
    if (!fmMatch) {
      errors.push(`${rel}: missing valid YAML frontmatter block (--- ... ---)`);
      continue;
    }
    const triggerMatch = fmMatch[1].match(/^trigger:\s*([A-Za-z0-9_-]+)\s*$/m);
    if (!triggerMatch || !VALID_RULE_TRIGGERS.has(triggerMatch[1])) {
      errors.push(
        `${rel}: invalid or missing frontmatter trigger (must be one of: ${[...VALID_RULE_TRIGGERS].join(", ")})`,
      );
    }
  }

  return { ok: errors.length === 0, checked, errors };
}

/** Check 3: Zero real secret literals across all Git-tracked files (zero blanket tests/** exemption). */
export function checkTrackedSecrets(repoRoot) {
  const errors = [];
  const rawList = execFileSync("git", ["ls-files", "-z"], { cwd: repoRoot });
  const trackedFiles = rawList.toString("utf8").split("\0").filter(Boolean);
  let scannedCount = 0;

  for (const rel of trackedFiles) {
    const full = path.join(repoRoot, rel);
    if (!fs.existsSync(full)) continue;
    const stat = fs.statSync(full);
    if (!stat.isFile()) continue;

    const buf = fs.readFileSync(full);
    // Skip binary files via NUL-byte sniff in first 8 KiB
    if (buf.subarray(0, 8192).includes(0)) continue;

    scannedCount += 1;
    const text = buf.toString("utf8");
    const wholeHit = detectRealSecretLiteral(text);
    if (!wholeHit) continue;

    // Locate exact line number without EVER echoing matched secret text!
    const lines = text.split(/\r?\n/);
    let reportedLine = false;
    for (let idx = 0; idx < lines.length; idx++) {
      const lineHit = detectRealSecretLiteral(lines[idx]);
      if (lineHit) {
        errors.push(`Potential real secret literal (${lineHit}) detected at ${rel}:${idx + 1}`);
        reportedLine = true;
      }
    }
    if (!reportedLine) {
      errors.push(`Potential real secret literal (${wholeHit}) detected in ${rel}`);
    }
  }

  return { ok: errors.length === 0, scannedCount, errors };
}

/**
 * Strip Dart //, ///, and nested /* ... *\/ comments while preserving string literals
 * and exact line count (newlines preserved so error line numbers match original source).
 */
export function stripDartCommentsPreserveLines(source) {
  let out = "";
  const len = source.length;
  let i = 0;

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : "";

    // Raw string literals r'...', r"...", r'''...''', r"""..."""
    if (ch === "r" && (next === "'" || next === '"')) {
      const quote = next;
      const isTriple = source.slice(i + 1, i + 4) === quote.repeat(3);
      const delim = isTriple ? quote.repeat(3) : quote;
      const start = i;
      i += 1 + delim.length;
      while (i < len && source.slice(i, i + delim.length) !== delim) {
        i += 1;
      }
      if (i < len) i += delim.length;
      out += source.slice(start, i);
      continue;
    }

    // Normal / triple string literals '...', "...", '''...''', """..."""
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const isTriple = source.slice(i, i + 3) === quote.repeat(3);
      const delim = isTriple ? quote.repeat(3) : quote;
      const start = i;
      i += delim.length;
      while (i < len) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source.slice(i, i + delim.length) === delim) {
          i += delim.length;
          break;
        }
        i += 1;
      }
      out += source.slice(start, i);
      continue;
    }

    // Line comment // or doc comment ///
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < len && source[i] !== "\n" && source[i] !== "\r") {
        i += 1;
      }
      continue;
    }

    // Block comment /* ... */ (supports Dart nesting)
    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (source[i] === "/" && source[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          if (source[i] === "\n") out += "\n";
          i += 1;
        }
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/** Check 4: Comment-stripped DAG-03 forbidden import guard across Flutter presentation/**. */
export function checkDag03PresentationImports(repoRoot) {
  const errors = [];
  const presDir = path.join(repoRoot, "apps", "client_flutter", "lib", "presentation");
  if (!fs.existsSync(presDir)) {
    return { ok: false, scannedFiles: 0, errors: [`Missing presentation directory: ${presDir}`] };
  }

  const dartFiles = walkFiles(presDir).filter((f) => f.toLowerCase().endsWith(".dart")).sort();
  if (dartFiles.length === 0) {
    return { ok: false, scannedFiles: 0, errors: ["No .dart files found under lib/presentation/"] };
  }

  // Match full import/export/part statements up to terminating semicolon so conditional
  // `if (dart.library.io) 'dart:io'` URIs are also audited.
  const directiveStmtRe = /(?:^|[\r\n;])\s*(import|export|part)\s+([^;]+);/g;
  const quotedUriRe = /r?(?:'([^'\r\n]+)'|"([^"\r\n]+)")/g;

  for (const full of dartFiles) {
    const rel = toPosixRel(full, repoRoot);
    const raw = fs.readFileSync(full, "utf8");
    const stripped = stripDartCommentsPreserveLines(raw);

    let stmtMatch;
    while ((stmtMatch = directiveStmtRe.exec(stripped)) !== null) {
      const directiveKind = stmtMatch[1];
      const stmtBody = stmtMatch[2];
      // Ignore `part of ...` library declarations (not file imports)
      if (directiveKind === "part" && /^\s*of\b/.test(stmtBody)) continue;

      const lineNum = stripped.slice(0, stmtMatch.index).split("\n").length;
      quotedUriRe.lastIndex = 0;
      let uriMatch;
      while ((uriMatch = quotedUriRe.exec(stmtBody)) !== null) {
        const uri = (uriMatch[1] ?? uriMatch[2] ?? "").trim();
        const normalizedUri = uri.replace(/\\/g, "/").toLowerCase();
        for (const forbidden of FORBIDDEN_DAG03_MATCHERS) {
          if (forbidden.match(normalizedUri)) {
            errors.push(
              `DAG-03 violation at ${rel}:${lineNum}: forbidden ${directiveKind} "${uri}" (matched ${forbidden.label})`,
            );
          }
        }
      }
    }
  }

  return { ok: errors.length === 0, scannedFiles: dartFiles.length, errors };
}

/** Strip trailing YAML inline comment outside single/double quotes. */
function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== "\\") inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

/** Strip optional matching surrounding YAML single/double quotes from a scalar token. */
function unquoteYamlScalar(raw) {
  const s = raw.trim();
  if (
    s.length >= 2 &&
    ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))
  ) {
    return s.slice(1, -1);
  }
  return s;
}

/** Split YAML flow-mapping interior on commas outside single/double quotes (fail-closed on unclosed quotes). */
function splitYamlFlowItems(inner) {
  const items = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
    } else if (ch === '"' && !inSingle && inner[i - 1] !== "\\") {
      inDouble = !inDouble;
      cur += ch;
    } else if (ch === "," && !inSingle && !inDouble) {
      items.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (inSingle || inDouble) return null;
  items.push(cur);
  return items;
}

/** Parse and validate a single `scope: access` entry for both block-form and inline flow-style `permissions:`. */
function validatePermissionEntry(rawEntry, isTopLevel, rel, lineNum, errors) {
  const entry = rawEntry.trim();
  const colonIdx = entry.indexOf(":");
  if (colonIdx <= 0) {
    errors.push(
      `${rel}:${lineNum}: unparseable or malformed entry inside ${isTopLevel ? "top-level" : "job-level"} permissions`,
    );
    return false;
  }
  const rawScope = entry.slice(0, colonIdx).trim();
  const rawAccess = entry.slice(colonIdx + 1).trim();
  if (!rawScope || !rawAccess) {
    errors.push(
      `${rel}:${lineNum}: unparseable or malformed entry inside ${isTopLevel ? "top-level" : "job-level"} permissions`,
    );
    return false;
  }
  const scope = unquoteYamlScalar(rawScope);
  const access = unquoteYamlScalar(rawAccess);
  if (!VALID_PERM_TOKEN_RE.test(scope) || !VALID_PERM_TOKEN_RE.test(access)) {
    errors.push(
      `${rel}:${lineNum}: unparseable or malformed entry inside ${isTopLevel ? "top-level" : "job-level"} permissions`,
    );
    return false;
  }
  const accessLower = access.toLowerCase();
  if (accessLower === "write") {
    errors.push(
      `${rel}:${lineNum}: forbidden write permission (${scope}: write) in ${isTopLevel ? "top-level" : "job-level"} permissions`,
    );
    return false;
  }
  if (access !== "read" && access !== "none") {
    errors.push(
      `${rel}:${lineNum}: unsupported permission access value (${scope}: ${access}) in ${isTopLevel ? "top-level" : "job-level"} permissions`,
    );
    return false;
  }
  if (isTopLevel && scope !== "contents" && access !== "none") {
    errors.push(
      `${rel}:${lineNum}: top-level permissions must be strictly contents: read (found ${scope}: ${access})`,
    );
    return false;
  }
  return isTopLevel && scope === "contents" && access === "read";
}

/** Check 5: .github/workflows/*.yml security self-audit (SEC-P4S6-SPEC-07). */
export function checkGithubWorkflowsSecurity(repoRoot) {
  const errors = [];
  const wfDir = path.join(repoRoot, ".github", "workflows");
  if (!fs.existsSync(wfDir)) {
    return { ok: false, scannedFiles: 0, errors: ["Missing .github/workflows directory"] };
  }

  const wfFiles = fs
    .readdirSync(wfDir, { withFileTypes: true })
    .filter((e) => e.isFile() && /\.(?:yml|yaml)$/i.test(e.name))
    .map((e) => path.join(wfDir, e.name))
    .sort();

  if (!wfFiles.some((f) => path.basename(f).toLowerCase() === "ci.yml")) {
    errors.push("Missing required primary CI workflow .github/workflows/ci.yml");
  }

  for (const full of wfFiles) {
    const rel = toPosixRel(full, repoRoot);
    const raw = fs.readFileSync(full, "utf8");
    const lines = raw.split(/\r?\n/);

    let hasTopLevelPermissions = false;
    let hasTopLevelContentsRead = false;
    let usesCount = 0;

    let inOnSection = false;
    let permBlock = null; // { indent: number, isTopLevel: boolean }
    let runBlockIndent = null; // active multiline `run: |` / `run: >` block indent

    for (let idx = 0; idx < lines.length; idx++) {
      const lineNum = idx + 1;
      const rawLine = lines[idx];
      const trimmed = rawLine.trim();
      const indent = rawLine.length - rawLine.trimStart().length;

      // Track multiline `run:` block first (comments inside bash scripts can still carry ${{ ... }})
      if (runBlockIndent !== null) {
        if (trimmed === "" || indent > runBlockIndent) {
          if (/\$\{\{[^}]*\bgithub\.(?:event\.|head_ref\b)/i.test(rawLine)) {
            errors.push(
              `${rel}:${lineNum}: untrusted GitHub expression (\${{ github.event.* / head_ref }}) inside run: block (anti-script-injection)`,
            );
          }
          if (FORBIDDEN_WORKFLOW_SECRET_RE.test(rawLine)) {
            errors.push(`${rel}:${lineNum}: forbidden secrets.* / secrets[...] reference inside PR CI run: block`);
          }
          continue;
        }
        runBlockIndent = null;
      }

      if (trimmed === "" || trimmed.startsWith("#")) continue;
      const codeLine = stripYamlComment(rawLine);
      const codeTrimmed = codeLine.trim();
      if (codeTrimmed === "") continue;

      // Zero secrets.* or secrets[...] references anywhere in PR verification workflows
      if (FORBIDDEN_WORKFLOW_SECRET_RE.test(codeLine)) {
        errors.push(`${rel}:${lineNum}: forbidden secrets.* / secrets[...] reference in PR verification workflow`);
      }

      // Close indented sections when dedenting
      if (inOnSection && indent === 0) {
        inOnSection = false;
      }
      if (permBlock !== null && indent <= permBlock.indent) {
        permBlock = null;
      }

      // Check `on:` triggers for pull_request_target / workflow_run
      if (indent === 0 && /^on\s*:/.test(codeTrimmed)) {
        inOnSection = true;
        if (/\b(?:pull_request_target|workflow_run)\b/.test(codeTrimmed)) {
          errors.push(`${rel}:${lineNum}: forbidden trigger (pull_request_target / workflow_run)`);
        }
        continue;
      }
      if (inOnSection) {
        if (/\b(?:pull_request_target|workflow_run)\b/.test(codeTrimmed)) {
          errors.push(`${rel}:${lineNum}: forbidden trigger (pull_request_target / workflow_run)`);
        }
      }

      // Check top-level and job-level `permissions:` blocks (block-form AND inline flow-style)
      const permHeaderMatch = codeLine.match(/^(\s*)permissions\s*:(.*)$/);
      if (permHeaderMatch) {
        const permIndent = permHeaderMatch[1].length;
        const inlineVal = permHeaderMatch[2].trim();
        const isTopLevel = permIndent === 0;
        if (isTopLevel) {
          hasTopLevelPermissions = true;
        }
        if (inlineVal) {
          if (inlineVal.startsWith("{")) {
            if (!inlineVal.endsWith("}")) {
              errors.push(
                `${rel}:${lineNum}: unclosed or multiline inline flow-style ${isTopLevel ? "top-level" : "job-level"} permissions`,
              );
            } else {
              const inner = inlineVal.slice(1, -1).trim();
              if (inner !== "") {
                const flowItems = splitYamlFlowItems(inner);
                if (!flowItems) {
                  errors.push(
                    `${rel}:${lineNum}: unparseable quoted inline flow-style ${isTopLevel ? "top-level" : "job-level"} permissions`,
                  );
                } else {
                  for (const item of flowItems) {
                    if (validatePermissionEntry(item, isTopLevel, rel, lineNum, errors)) {
                      hasTopLevelContentsRead = true;
                    }
                  }
                }
              }
            }
          } else {
            const scalar = unquoteYamlScalar(inlineVal);
            const scalarLower = scalar.toLowerCase();
            if (scalarLower === "write-all" || /\bwrite(?:-all)?\b/i.test(inlineVal)) {
              errors.push(
                `${rel}:${lineNum}: forbidden write scope in ${isTopLevel ? "top-level" : "job-level"} permissions`,
              );
            } else if (scalarLower === "read-all") {
              if (isTopLevel) {
                errors.push(
                  `${rel}:${lineNum}: top-level permissions must be strictly contents: read (found ${scalar})`,
                );
              }
            } else {
              errors.push(
                `${rel}:${lineNum}: unparseable or unsupported inline ${isTopLevel ? "top-level" : "job-level"} permissions value`,
              );
            }
          }
        } else {
          permBlock = { indent: permIndent, isTopLevel };
        }
        continue;
      }

      if (permBlock !== null) {
        if (validatePermissionEntry(codeTrimmed, permBlock.isTopLevel, rel, lineNum, errors)) {
          hasTopLevelContentsRead = true;
        }
      }

      // Check `uses:` strict 40-char lowercase hex SHA pinning
      if (/^\s*-?\s*uses\s*:/.test(codeLine)) {
        usesCount += 1;
        if (!PINNED_USES_RE.test(rawLine.trimEnd())) {
          errors.push(
            `${rel}:${lineNum}: unpinned or malformed uses: reference (must pin exact 40-char lowercase hex commit SHA)`,
          );
        }
      }

      // Check single-line or multiline `run:` blocks for script injection
      const runMatch = codeLine.match(/^(\s*)(?:-\s+)?run\s*:(.*)$/);
      if (runMatch) {
        const baseIndent = runMatch[1].length + (codeLine.includes("- run:") ? 2 : 0);
        const runVal = runMatch[2].trim();
        if (/^[|>][+-]?\d*$/.test(runVal)) {
          runBlockIndent = baseIndent;
        } else if (/\$\{\{[^}]*\bgithub\.(?:event\.|head_ref\b)/i.test(runVal)) {
          errors.push(
            `${rel}:${lineNum}: untrusted GitHub expression (\${{ github.event.* / head_ref }}) inside run: command`,
          );
        }
      }
    }

    if (!hasTopLevelPermissions || !hasTopLevelContentsRead) {
      errors.push(`${rel}: missing explicit top-level "permissions: contents: read"`);
    }
    if (usesCount === 0) {
      errors.push(`${rel}: workflow contains 0 uses: steps (unexpected/empty workflow)`);
    }
  }

  return { ok: errors.length === 0, scannedFiles: wfFiles.length, errors };
}

/** Check 6: Stage 0 PR Blast-Radius Diff-Cap Audit (strict SHA40 validation + execFileSync only). */
export function checkPrBlastRadius(repoRoot, env = process.env) {
  const eventName = String(env.CI_EVENT_NAME || "").trim();
  const baseSha = String(env.CI_BASE_SHA || "").trim();
  const headSha = String(env.CI_HEAD_SHA || "").trim();
  const branchName = String(env.CI_BRANCH_NAME || env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || "").trim();

  const shouldAuditDiff = eventName === "pull_request" || baseSha !== "" || headSha !== "";
  if (!shouldAuditDiff) {
    return {
      ok: true,
      skipped: true,
      summary: "No PR base/head SHAs supplied (non-PR local/push run); Stage 0 diff-cap check skipped.",
      errors: [],
    };
  }

  const errors = [];
  if (!SHA40_RE.test(baseSha)) {
    errors.push(`Invalid or missing CI_BASE_SHA (must strictly match /^[0-9a-f]{40}$/)`);
  }
  if (!SHA40_RE.test(headSha)) {
    errors.push(`Invalid or missing CI_HEAD_SHA (must strictly match /^[0-9a-f]{40}$/)`);
  }
  if (errors.length > 0) {
    return { ok: false, skipped: false, summary: "", errors };
  }

  // Strictly execFileSync with argument array — zero shell interpolation!
  const diffOut = execFileSync("git", ["diff", "--numstat", `${baseSha}...${headSha}`], {
    cwd: repoRoot,
    encoding: "utf8",
  });

  const changedFiles = [];
  let totalLoc = 0;
  let highestTier = 3; // 1 = highest risk, 3 = lowest risk

  for (const line of diffOut.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const parts = line.split("\t");
    if (parts.length < 3) continue;
    const added = parts[0] === "-" ? 0 : Number.parseInt(parts[0], 10) || 0;
    const deleted = parts[1] === "-" ? 0 : Number.parseInt(parts[1], 10) || 0;
    const filePath = parts.slice(2).join("\t");
    const cls = classifyPath(filePath);
    if (cls.tier < highestTier) highestTier = cls.tier;
    totalLoc += added + deleted;
    changedFiles.push({ filePath, tier: cls.tier, added, deleted });
  }

  const tier1Files = changedFiles.filter((f) => f.tier === 1);
  const isAutonomousBranch =
    /^(?:r3-auto|dryrun\/r3-)/i.test(branchName) ||
    env.PCA_AUTONOMOUS_R3 === "1" ||
    env.PCA_BLAST_RADIUS_MODE === "autonomous";

  if (isAutonomousBranch) {
    if (tier1Files.length > 0) {
      errors.push(
        `Autonomous R3 branch "${branchName}" modified ${tier1Files.length} Tier-1 protected path(s): ${tier1Files.map((f) => f.filePath).join(", ")}`,
      );
    }
    if (highestTier === 2 && (changedFiles.length > 8 || totalLoc > 300)) {
      errors.push(
        `Autonomous R3 Tier-2 diff cap exceeded: ${changedFiles.length} files / ${totalLoc} LOC (cap: <= 8 files / <= 300 LOC)`,
      );
    }
    if (highestTier === 3 && (changedFiles.length > 5 || totalLoc > 150)) {
      errors.push(
        `Autonomous R3 Tier-3 diff cap exceeded: ${changedFiles.length} files / ${totalLoc} LOC (cap: <= 5 files / <= 150 LOC)`,
      );
    }
  }

  const mode = isAutonomousBranch ? "ENFORCED (Autonomous R3)" : "ADVISORY (Human PR)";
  const summary = `Stage 0 PR Blast-Radius [${mode}]: files=${changedFiles.length}, loc=${totalLoc}, highest_tier=Tier ${highestTier}, tier1_files=${tier1Files.length}`;
  return { ok: errors.length === 0, skipped: false, summary, errors };
}

const FORBIDDEN_KIJIJI_BRAND_PATTERNS = [
  { label: "hardcoded Bitcoin Babies branding", re: /bitcoin[\s_-]+babies/i },
  { label: "legacy pilot package org.bitcoinbabies.community", re: /org\.bitcoinbabies\.community/i },
  { label: "legacy pilot domain bitcoinbabies.org", re: /bitcoinbabies\.org/i },
  { label: "legacy BitcoinBabiesTokens symbol", re: /\bBitcoinBabiesTokens\b/ },
  { label: "legacy buildBitcoinBabiesTheme symbol", re: /\bbuildBitcoinBabiesTheme\b/ },
];

const FORBIDDEN_ANDROID_PRESENCE_PERM_RE =
  /\b(?:android\.permission\.)?(?:BLUETOOTH_SCAN|ACCESS_FINE_LOCATION|ACCESS_COARSE_LOCATION|ACCESS_BACKGROUND_LOCATION)\b/i;

/** Check 7: Neutral Kijiji Platform Hygiene & Zero-GPS Android Manifest Guard (ADR-0006 §7 #1 NEG-19). */
export function checkNeutralKijijiHygiene(repoRoot) {
  const errors = [];
  const targetFiles = [];

  const requiredDirs = [
    path.join(repoRoot, "apps", "client_flutter", "lib"),
    path.join(repoRoot, "apps", "client_flutter", "android", "app", "src", "main", "kotlin"),
  ];
  for (const dir of requiredDirs) {
    const relDir = toPosixRel(dir, repoRoot);
    if (!fs.existsSync(dir)) {
      errors.push(`NEG-19: missing required neutral runtime directory: ${relDir}`);
      continue;
    }
    const found = walkFiles(dir).sort();
    if (found.length === 0) {
      errors.push(`NEG-19: no files found under required neutral runtime directory: ${relDir}`);
    } else {
      targetFiles.push(...found);
    }
  }

  const requiredSingleFiles = [
    "apps/client_flutter/web/index.html",
    "apps/client_flutter/android/app/build.gradle.kts",
    "apps/client_flutter/android/app/src/main/AndroidManifest.xml",
    "crates/app-runtime/src/lib.rs",
    "infra/compose/.env.byor.example",
    "infra/compose/.env.postgres-observability.example",
  ];
  for (const rel of requiredSingleFiles) {
    const full = path.join(repoRoot, rel);
    if (!fs.existsSync(full)) {
      errors.push(`NEG-19: missing required neutral runtime file: ${rel}`);
    } else {
      targetFiles.push(full);
    }
  }

  let scannedFiles = 0;
  for (const full of targetFiles) {
    const rel = toPosixRel(full, repoRoot);
    const buf = fs.readFileSync(full);
    if (buf.subarray(0, 8192).includes(0)) continue; // skip binary assets
    scannedFiles += 1;
    const lines = buf.toString("utf8").split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      for (const pat of FORBIDDEN_KIJIJI_BRAND_PATTERNS) {
        if (pat.re.test(line)) {
          errors.push(`NEG-19 violation at ${rel}:${idx + 1}: forbidden ${pat.label}`);
        }
      }
    }
  }

  // Verify AndroidManifest.xml declares android:label="Kijiji" and ZERO BT-scan / GPS permissions.
  const manifestRel = "apps/client_flutter/android/app/src/main/AndroidManifest.xml";
  const manifestFull = path.join(repoRoot, manifestRel);
  if (fs.existsSync(manifestFull)) {
    const rawManifest = fs.readFileSync(manifestFull, "utf8");
    const strippedManifest = rawManifest.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
    if (!/\bandroid:label\s*=\s*"Kijiji"/.test(strippedManifest)) {
      errors.push(`NEG-19 violation in ${manifestRel}: missing required android:label="Kijiji"`);
    }
    const manifestLines = strippedManifest.split(/\r?\n/);
    for (let idx = 0; idx < manifestLines.length; idx++) {
      const permMatch = manifestLines[idx].match(FORBIDDEN_ANDROID_PRESENCE_PERM_RE);
      if (permMatch) {
        errors.push(
          `NEG-19 violation at ${manifestRel}:${idx + 1}: forbidden Zero-GPS/BT-scan permission (${permMatch[0]})`,
        );
      }
    }
  }

  // Verify Android build.gradle.kts declares neutral pre-store org.kijiji.community package ID (zero personal domain).
  const gradleRel = "apps/client_flutter/android/app/build.gradle.kts";
  const gradleFull = path.join(repoRoot, gradleRel);
  if (fs.existsSync(gradleFull)) {
    const gradleCode = stripDartCommentsPreserveLines(fs.readFileSync(gradleFull, "utf8"));
    if (!/^\s*namespace\s*=\s*"org\.kijiji\.community"/m.test(gradleCode)) {
      errors.push(`NEG-19 violation in ${gradleRel}: namespace must be "org.kijiji.community"`);
    }
    if (!/^\s*applicationId\s*=\s*"org\.kijiji\.community"/m.test(gradleCode)) {
      errors.push(`NEG-19 violation in ${gradleRel}: applicationId must be "org.kijiji.community"`);
    }
    if (/rindingvijk/i.test(gradleCode)) {
      errors.push(
        `NEG-19 violation in ${gradleRel}: personal interim domain rindingvijk must NOT appear in Android Gradle config`,
      );
    }
  }

  // Verify crates/core-types/src/constants.rs does NOT retain placeholder DEFAULT_FALLBACK_LNURL_DOMAIN = "kijiji.app".
  const constantsRel = "crates/core-types/src/constants.rs";
  const constantsFull = path.join(repoRoot, constantsRel);
  if (!fs.existsSync(constantsFull)) {
    errors.push(`NEG-19: missing required constants file: ${constantsRel}`);
  } else {
    scannedFiles += 1;
    const rawConstants = fs.readFileSync(constantsFull, "utf8");
    const matches = [
      ...rawConstants.matchAll(
        /^\s*pub\s+const\s+DEFAULT_FALLBACK_LNURL_DOMAIN\s*:\s*&str\s*=\s*"([^"]*)"\s*;/gm,
      ),
    ];
    if (matches.length === 0) {
      errors.push(
        `NEG-19 violation in ${constantsRel}: missing pub const DEFAULT_FALLBACK_LNURL_DOMAIN: &str`,
      );
    } else {
      for (const m of matches) {
        const val = m[1].trim();
        if (val === "" || val.toLowerCase() === "kijiji.app") {
          errors.push(
            `NEG-19 violation in ${constantsRel}: DEFAULT_FALLBACK_LNURL_DOMAIN must NOT be placeholder "kijiji.app" or empty (found "${m[1]}")`,
          );
        }
      }
    }
  }

  return { ok: errors.length === 0, scannedFiles, errors };
}

export function runAllGovernanceChecks(repoRoot = process.cwd(), env = process.env) {
  const results = {
    workflows: checkNoDeprecatedWorkflows(repoRoot),
    ruleCaps: checkRuleCapsAndFrontmatter(repoRoot),
    secrets: checkTrackedSecrets(repoRoot),
    dag03: checkDag03PresentationImports(repoRoot),
    githubWorkflows: checkGithubWorkflowsSecurity(repoRoot),
    blastRadius: checkPrBlastRadius(repoRoot, env),
    neutralKijiji: checkNeutralKijijiHygiene(repoRoot),
  };

  const allErrors = Object.values(results).flatMap((r) => r.errors);
  return { ok: allErrors.length === 0, results, errors: allErrors };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMain) {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const { ok, results, errors } = runAllGovernanceChecks(repoRoot, process.env);

  if (!ok) {
    for (const err of errors) {
      console.error(`FATAL: ${err}`);
    }
    process.exit(1);
  }

  const maxRuleBytes = Math.max(...results.ruleCaps.checked.map((c) => c.bytes));
  const totalRuleBytes = results.ruleCaps.checked.reduce((a, c) => a + c.bytes, 0);
  console.log("PASS [Check 1/7]: 0 deprecated .agents/workflows/** paths");
  console.log(
    `PASS [Check 2/7]: ${results.ruleCaps.checked.length} rule/entrypoint files < ${RULE_BYTE_CAP} B (max=${maxRuleBytes} B, total=${totalRuleBytes} B, valid trigger frontmatter)`,
  );
  console.log(`PASS [Check 3/7]: 0 real secret literals across ${results.secrets.scannedCount} tracked files`);
  console.log(
    `PASS [Check 4/7]: 0 DAG-03 forbidden imports across ${results.dag03.scannedFiles} presentation/*.dart files`,
  );
  console.log(
    `PASS [Check 5/7]: ${results.githubWorkflows.scannedFiles} workflow file(s) passed read-only permissions, SHA-40 pinning, anti-injection & zero-secrets audit`,
  );
  console.log(`PASS [Check 6/7]: ${results.blastRadius.summary}`);
  console.log(
    `PASS [Check 7/7]: Neutral Kijiji platform hygiene (NEG-19) passed across ${results.neutralKijiji.scannedFiles} runtime file(s)`,
  );
  process.exit(0);
}
