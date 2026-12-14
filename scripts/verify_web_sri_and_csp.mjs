#!/usr/bin/env node
/**
 * Project_Communty_App — Offline Web Companion SHA-384 SRI, Strict CSP & CDN Sovereignty Verifier
 * Enforces docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md §1.4 C & SEC-P4S6-SPEC-07.
 *
 * Operates strictly on build output (default: apps/client_flutter/build/web),
 * NEVER mutating Git-tracked apps/client_flutter/web/index.html.
 *
 * Usage:
 *   node scripts/verify_web_sri_and_csp.mjs [--dir apps/client_flutter/build/web] [--verify-only]
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLACEHOLDER_TOKEN = "PLACEHOLDER_FILLED_BY_HERMETIC_BUILD";
const PLACEHOLDER_SRI = `sha384-${PLACEHOLDER_TOKEN}`;
const SHA384_SRI_RE = /^sha384-[A-Za-z0-9+/=]{64}$/;

// Strictly linear-time literal-host regex (zero optional-prefix ReDoS backtracking on 3.5 MB main.dart.js!)
const FORBIDDEN_CDN_RE =
  /(?:unpkg\.com|gstatic\.com|fonts\.googleapis\.com|ajax\.googleapis\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|cdn\.skypack\.dev|esm\.sh)/gi;

// Exact Flutter 3.x SDK dead-code loader ternary (unreachable when _flutter.buildConfig.useLocalCanvasKit === true)
const FLUTTER_SDK_DEAD_CANVASKIT_RE =
  /![A-Za-z_$][\w$]*\.useLocalCanvasKit\?[A-Za-z_$][\w$]*\("https:\/\/www\.gstatic\.com\/flutter-canvaskit",[A-Za-z_$][\w$]*\.engineRevision\):"canvaskit"/;

// Exact Flutter 3.x dart:ui_web EngineConfiguration.fontFallbackBaseUrl fallback literal
// (blocked at runtime by strict CSP default-src 'self'; connect-src 'self' wss:)
const FLUTTER_SDK_FONT_FALLBACK_RE =
  /\bfontFallbackBaseUrl\b[\s\S]{0,40}?return\s+[A-Za-z_$][\w$]*==null\?"https:\/\/fonts\.gstatic\.com\/s\/":[A-Za-z_$][\w$]*/;

function computeSha384Sri(bytes) {
  return `sha384-${crypto.createHash("sha384").update(bytes).digest("base64")}`;
}

function walkJsAndHtmlFiles(dirPath, out = []) {
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walkJsAndHtmlFiles(full, out);
    } else if (entry.isFile() && /\.(?:js|html)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function parseHtmlAttributes(attrText) {
  const attrs = new Map();
  const attrRe = /([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = attrRe.exec(attrText)) !== null) {
    const name = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? "";
    attrs.set(name, val);
  }
  return attrs;
}

function isLocalRelativeAssetPath(src) {
  if (!src || typeof src !== "string") return false;
  const trimmed = src.trim();
  if (!trimmed) return false;
  if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(trimmed)) return false;
  if (trimmed.startsWith("/") || trimmed.includes("\\")) return false;
  const segments = trimmed.split("/");
  if (segments.some((seg) => seg === ".." || seg === "")) return false;
  return true;
}

function parseCspDirectives(cspContent) {
  const directives = new Map();
  const errors = [];
  for (const rawPart of cspContent.split(";")) {
    const part = rawPart.trim();
    if (!part) continue;
    const tokens = part.split(/\s+/).filter(Boolean);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);
    if (directives.has(name)) {
      errors.push(`Duplicate CSP directive "${name}"`);
    }
    directives.set(name, values);
  }
  return { directives, errors };
}

function verifyStrictCsp(cleanHtml) {
  const errors = [];
  const metaRe = /<meta\b([^>]*)>/gi;
  let cspContent = null;
  let cspMetaCount = 0;

  let m;
  while ((m = metaRe.exec(cleanHtml)) !== null) {
    const attrs = parseHtmlAttributes(m[1]);
    if ((attrs.get("http-equiv") || "").trim().toLowerCase() === "content-security-policy") {
      cspMetaCount += 1;
      cspContent = (attrs.get("content") || "").trim();
    }
  }

  if (cspMetaCount !== 1 || !cspContent) {
    return {
      ok: false,
      errors: [`Expected strictly 1 <meta http-equiv="Content-Security-Policy"> tag, found ${cspMetaCount}`],
    };
  }

  const { directives, errors: parseErrors } = parseCspDirectives(cspContent);
  errors.push(...parseErrors);

  // Check zero 'unsafe-eval' (JS) and zero 'unsafe-inline' across ALL directives
  for (const [name, vals] of directives.entries()) {
    for (const tok of vals) {
      const lower = tok.toLowerCase();
      if (lower === "'unsafe-eval'") {
        errors.push(`Forbidden CSP token 'unsafe-eval' in directive "${name}"`);
      }
      if (lower === "'unsafe-inline'") {
        errors.push(`Forbidden CSP token 'unsafe-inline' in directive "${name}"`);
      }
    }
  }

  const assertExactSet = (directiveName, expectedTokens) => {
    const actual = directives.get(directiveName);
    if (!actual) {
      errors.push(`Missing required CSP directive "${directiveName}"`);
      return;
    }
    const actualNorm = actual.map((t) => t.toLowerCase()).sort();
    const expectedNorm = [...expectedTokens].map((t) => t.toLowerCase()).sort();
    if (
      actualNorm.length !== expectedNorm.length ||
      actualNorm.some((v, idx) => v !== expectedNorm[idx])
    ) {
      errors.push(
        `CSP directive "${directiveName}" must be strictly [${expectedTokens.join(" ")}], found [${actual.join(" ")}]`,
      );
    }
  };

  assertExactSet("default-src", ["'self'"]);
  assertExactSet("script-src", ["'self'", "'wasm-unsafe-eval'"]);
  assertExactSet("connect-src", ["'self'", "wss:"]);
  assertExactSet("object-src", ["'none'"]);
  assertExactSet("base-uri", ["'none'"]);
  assertExactSet("frame-ancestors", ["'none'"]);

  return { ok: errors.length === 0, errors };
}

function verifyStrictReferrer(cleanHtml) {
  const metaRe = /<meta\b([^>]*)>/gi;
  let found = false;
  let m;
  while ((m = metaRe.exec(cleanHtml)) !== null) {
    const attrs = parseHtmlAttributes(m[1]);
    if ((attrs.get("name") || "").trim().toLowerCase() === "referrer") {
      if ((attrs.get("content") || "").trim().toLowerCase() === "no-referrer") {
        found = true;
      } else {
        return {
          ok: false,
          errors: [
            `<meta name="referrer"> content must be strictly "no-referrer", found "${attrs.get("content") || ""}"`,
          ],
        };
      }
    }
  }
  if (!found) {
    return { ok: false, errors: ['Missing required <meta name="referrer" content="no-referrer"> tag'] };
  }
  return { ok: true, errors: [] };
}

function verifyAllScriptTagsSri(cleanHtml, resolvedBuildDir) {
  const errors = [];
  const verifiedScripts = [];
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;

  let m;
  while ((m = scriptRe.exec(cleanHtml)) !== null) {
    const attrText = m[1];
    const body = m[2];
    const attrs = parseHtmlAttributes(attrText);

    if (body.trim() !== "") {
      errors.push("Forbidden inline <script> block detected in build/web/index.html");
      continue;
    }

    const src = (attrs.get("src") || "").trim();
    if (!isLocalRelativeAssetPath(src)) {
      errors.push(
        `Script tag has missing, external, or non-relative src="${src}" (only local relative build/web assets permitted)`,
      );
      continue;
    }

    const assetPath = path.resolve(resolvedBuildDir, src);
    const buildPrefix = resolvedBuildDir.endsWith(path.sep)
      ? resolvedBuildDir
      : `${resolvedBuildDir}${path.sep}`;
    if (!assetPath.toLowerCase().startsWith(buildPrefix.toLowerCase())) {
      errors.push(`Script src="${src}" escapes build/web root directory`);
      continue;
    }
    if (!fs.existsSync(assetPath) || !fs.statSync(assetPath).isFile()) {
      errors.push(`Script asset not found on disk: ${src}`);
      continue;
    }

    const crossorigin = (attrs.get("crossorigin") || "").trim().toLowerCase();
    if (crossorigin !== "anonymous") {
      errors.push(`Script "${src}" missing required crossorigin="anonymous" (found "${crossorigin}")`);
    }

    const integrity = (attrs.get("integrity") || "").trim();
    if (!SHA384_SRI_RE.test(integrity)) {
      errors.push(`Script "${src}" has missing or malformed SHA-384 integrity attribute ("${integrity}")`);
      continue;
    }

    const actualSri = computeSha384Sri(fs.readFileSync(assetPath));
    if (integrity !== actualSri) {
      errors.push(`Script "${src}" SHA-384 SRI mismatch: index.html has ${integrity}, disk is ${actualSri}`);
      continue;
    }

    verifiedScripts.push({ src, integrity });
  }

  // Ensure no unclosed <script> tag bypassed the paired tag regex
  const withoutScripts = cleanHtml.replace(scriptRe, "");
  if (/<script\b/i.test(withoutScripts)) {
    errors.push("Unclosed or malformed <script> tag detected in build/web/index.html");
  }

  if (verifiedScripts.length === 0 && errors.length === 0) {
    errors.push("Expected at least 1 local <script> tag with SHA-384 SRI in build/web/index.html");
  }

  return { ok: errors.length === 0, verifiedScripts, errors };
}

function verifyOfflineCanvasKitAndRecursiveCdnScan(resolvedBuildDir, cspOk) {
  const errors = [];
  const sdkDeadBranchNotes = [];

  // Proof 1: Flutter offline build (--no-web-resources-cdn) sets useLocalCanvasKit: true
  const bootstrapPath = path.join(resolvedBuildDir, "flutter_bootstrap.js");
  if (!fs.existsSync(bootstrapPath)) {
    return {
      ok: false,
      scannedFiles: 0,
      sdkDeadBranchNotes,
      errors: ["Missing build/web/flutter_bootstrap.js"],
    };
  }
  const bootstrapText = fs.readFileSync(bootstrapPath, "utf8");
  const hasUseLocalCanvasKit = /"useLocalCanvasKit"\s*:\s*true\b/.test(bootstrapText);
  if (!hasUseLocalCanvasKit) {
    errors.push(
      'build/web/flutter_bootstrap.js missing "useLocalCanvasKit":true (build MUST use --no-web-resources-cdn)',
    );
  }

  // Proof 2: Local CanvasKit JS + Wasm artifacts exist on disk
  for (const relAsset of ["canvaskit/canvaskit.js", "canvaskit/canvaskit.wasm"]) {
    const assetPath = path.join(resolvedBuildDir, relAsset);
    if (!fs.existsSync(assetPath) || fs.statSync(assetPath).size === 0) {
      errors.push(`Missing local offline CanvasKit artifact: build/web/${relAsset}`);
    }
  }

  // Proof 3: Recursive scan across ALL build/web/**/*.{js,html}
  const files = walkJsAndHtmlFiles(resolvedBuildDir).sort();
  for (const full of files) {
    const rel = path.relative(resolvedBuildDir, full).replace(/\\/g, "/");
    const content = fs.readFileSync(full, "utf8");
    const isHtml = rel.toLowerCase().endsWith(".html");

    FORBIDDEN_CDN_RE.lastIndex = 0;
    let m;
    let deadCanvasKitMatched = 0;
    let sdkFontFallbackMatched = 0;

    while ((m = FORBIDDEN_CDN_RE.exec(content)) !== null) {
      const matchedUrl = m[0];
      const ctxStart = Math.max(0, m.index - 80);
      const ctxEnd = Math.min(content.length, m.index + matchedUrl.length + 80);
      const contextWindow = content.slice(ctxStart, ctxEnd);

      // Zero exceptions in any HTML file
      if (!isHtml && errors.length === 0) {
        if (
          (rel === "flutter.js" || rel === "flutter_bootstrap.js") &&
          hasUseLocalCanvasKit &&
          deadCanvasKitMatched === 0 &&
          FLUTTER_SDK_DEAD_CANVASKIT_RE.test(contextWindow)
        ) {
          deadCanvasKitMatched += 1;
          sdkDeadBranchNotes.push(
            `${rel}: unreachable Flutter SDK ternary branch (!useLocalCanvasKit -> gstatic flutter-canvaskit) neutralized by useLocalCanvasKit:true + local canvaskit.wasm`,
          );
          continue;
        }

        if (
          rel === "main.dart.js" &&
          cspOk &&
          sdkFontFallbackMatched === 0 &&
          FLUTTER_SDK_FONT_FALLBACK_RE.test(contextWindow)
        ) {
          sdkFontFallbackMatched += 1;
          sdkDeadBranchNotes.push(
            `${rel}: Flutter SDK dart:ui_web fontFallbackBaseUrl literal (fonts.gstatic.com/s/) blocked at runtime by strict CSP default-src 'self'; connect-src 'self' wss:`,
          );
          continue;
        }
      }

      errors.push(`Forbidden external CDN URL detected in build/web/${rel}: "${matchedUrl}"`);
    }
  }

  return { ok: errors.length === 0, scannedFiles: files.length, sdkDeadBranchNotes, errors };
}

export function stampAndVerifyWebBuild(buildDir, { verifyOnly = false, repoRoot = process.cwd() } = {}) {
  const resolvedBuildDir = path.resolve(buildDir);
  const trackedWebDir = path.resolve(repoRoot, "apps", "client_flutter", "web");

  if (resolvedBuildDir.toLowerCase() === trackedWebDir.toLowerCase()) {
    return {
      ok: false,
      errors: [
        "Refusing to operate on Git-tracked apps/client_flutter/web (must target build output e.g. apps/client_flutter/build/web)",
      ],
    };
  }

  if (!fs.existsSync(resolvedBuildDir) || !fs.statSync(resolvedBuildDir).isDirectory()) {
    return { ok: false, errors: [`Web build directory not found: ${resolvedBuildDir}`] };
  }

  const indexPath = path.join(resolvedBuildDir, "index.html");
  const bootstrapPath = path.join(resolvedBuildDir, "flutter_bootstrap.js");
  if (!fs.existsSync(indexPath)) {
    return { ok: false, errors: [`Missing ${indexPath}`] };
  }
  if (!fs.existsSync(bootstrapPath)) {
    return { ok: false, errors: [`Missing ${bootstrapPath}`] };
  }

  let stamped = false;
  if (!verifyOnly) {
    const bootstrapDigest = computeSha384Sri(fs.readFileSync(bootstrapPath));
    const originalHtml = fs.readFileSync(indexPath, "utf8");
    let updatedHtml = originalHtml;

    if (updatedHtml.includes(PLACEHOLDER_SRI)) {
      updatedHtml = updatedHtml.split(PLACEHOLDER_SRI).join(bootstrapDigest);
    } else {
      // Refresh an existing flutter_bootstrap.js SHA-384 integrity hash on rebuild
      updatedHtml = updatedHtml.replace(
        /(<script\b[^>]*\bsrc=["']flutter_bootstrap\.js["'][^>]*\bintegrity=["'])sha384-[^"']*(["'][^>]*>)/i,
        `$1${bootstrapDigest}$2`,
      );
    }

    if (updatedHtml !== originalHtml) {
      fs.writeFileSync(indexPath, updatedHtml, "utf8");
      stamped = true;
    }
  }

  // Re-read index.html from disk and run all 5 fail-closed checks
  const html = fs.readFileSync(indexPath, "utf8");
  const errors = [];

  // Check 1: Zero placeholder tokens remain
  if (html.includes(PLACEHOLDER_TOKEN)) {
    errors.push(`Unresolved ${PLACEHOLDER_TOKEN} placeholder remains in ${indexPath}`);
  }

  const cleanHtml = html.replace(/<!--[\s\S]*?-->/g, "");

  // Check 2: Universal <script> SHA-384 SRI & zero inline scripts
  const sriRes = verifyAllScriptTagsSri(cleanHtml, resolvedBuildDir);
  errors.push(...sriRes.errors);

  // Check 3: Strict CSP (including connect-src 'self' wss:, zero unsafe-eval/unsafe-inline)
  const cspRes = verifyStrictCsp(cleanHtml);
  errors.push(...cspRes.errors);

  // Check 4: Strict <meta name="referrer" content="no-referrer">
  const refRes = verifyStrictReferrer(cleanHtml);
  errors.push(...refRes.errors);

  // Check 5: Offline local CanvasKit proof & recursive CDN scan across build/web/**/*.{js,html}
  const cdnRes = verifyOfflineCanvasKitAndRecursiveCdnScan(resolvedBuildDir, cspRes.ok);
  errors.push(...cdnRes.errors);

  return {
    ok: errors.length === 0,
    stamped,
    verifyOnly,
    verifiedScripts: sriRes.verifiedScripts,
    scannedFiles: cdnRes.scannedFiles,
    sdkDeadBranchNotes: cdnRes.sdkDeadBranchNotes,
    errors,
  };
}

function parseCliArgs(argv) {
  let dir = path.join("apps", "client_flutter", "build", "web");
  let verifyOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--dir") {
      if (i + 1 >= argv.length) throw new Error("--dir requires a path argument");
      dir = argv[++i];
    } else if (arg === "--verify-only") {
      verifyOnly = true;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return { dir, verifyOnly };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMain) {
  try {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    const { dir, verifyOnly } = parseCliArgs(process.argv.slice(2));
    const res = stampAndVerifyWebBuild(dir, { verifyOnly, repoRoot });

    if (!res.ok) {
      for (const err of res.errors) {
        console.error(`FATAL: ${err}`);
      }
      process.exit(1);
    }

    const mode = verifyOnly ? "verify-only" : res.stamped ? "stamped+verified" : "already-stamped+verified";
    console.log(
      `PASS [Web SRI & CSP (${mode})]: verified ${res.verifiedScripts.length} local <script> SHA-384 SRI tag(s), 0 inline scripts, 0 placeholders`,
    );
    for (const s of res.verifiedScripts) {
      console.log(`  - ${s.src}: ${s.integrity} (crossorigin="anonymous")`);
    }
    console.log(
      "PASS [Web CSP & Referrer]: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; referrer=no-referrer",
    );
    console.log(
      `PASS [Offline Sovereignty]: useLocalCanvasKit=true + local canvaskit.wasm + 0 unauthorized external CDN URLs across ${res.scannedFiles} build/web/**/*.{js,html} files`,
    );
    for (const note of res.sdkDeadBranchNotes) {
      console.log(`  INFO [Flutter SDK guarded fallback]: ${note}`);
    }
    process.exit(0);
  } catch (err) {
    console.error(`FATAL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
