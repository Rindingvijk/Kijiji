#!/usr/bin/env node
/**
 * Project_Communty_App — Offline Web Companion SHA-384 SRI, Strict CSP, Caddy Edge & CDN Sovereignty Verifier
 * Enforces docs/ops/PHASE_4_CI_AND_R3_DRYRUN_SPEC.md §1.4 C, SEC-P4S6-SPEC-07,
 * SEC-P4S6-CODE-04 (strict CSP across ALL directives), and OPS-P4S6-04 #1 (Caddy HTTP headers).
 *
 * Operates strictly on build output (default: apps/client_flutter/build/web),
 * NEVER mutating Git-tracked apps/client_flutter/web/index.html.
 *
 * Usage:
 *   node scripts/verify_web_sri_and_csp.mjs [--dir apps/client_flutter/build/web] [--verify-only] [--skip-caddy]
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

const REQUIRED_WEB_CSP_DIRECTIVES = new Map([
  ["default-src", ["'self'"]],
  ["script-src", ["'self'", "'wasm-unsafe-eval'"]],
  ["connect-src", ["'self'", "wss:"]],
  ["object-src", ["'none'"]],
  ["base-uri", ["'none'"]],
  ["frame-ancestors", ["'none'"]],
]);

const REQUIRED_ADMIN_CSP_DIRECTIVES = new Map([
  ["default-src", ["'self'"]],
  ["script-src", ["'self'"]],
  ["style-src", ["'self'"]],
  ["img-src", ["'self'", "data:"]],
  ["connect-src", ["'self'", "wss:"]],
  ["object-src", ["'none'"]],
  ["base-uri", ["'none'"]],
  ["frame-ancestors", ["'none'"]],
  ["form-action", ["'self'"]],
]);

const ALLOWED_YOUTUBE_NOCOOKIE_ORIGIN = "https://www.youtube-nocookie.com";

const FORBIDDEN_UNSAFE_CSP_TOKENS = new Set([
  "'unsafe-eval'",
  "'unsafe-inline'",
  "'unsafe-hashes'",
  "'strict-dynamic'",
]);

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

export function parseCspDirectives(cspContent) {
  const directives = new Map();
  const errors = [];
  if (typeof cspContent !== "string") {
    return { directives, errors: ["CSP value must be a non-empty string"] };
  }
  if (cspContent.includes(",")) {
    errors.push('Forbidden comma "," in CSP value (CSP3 multi-policy injection forbidden)');
  }
  for (const rawPart of cspContent.split(";")) {
    const part = rawPart.trim();
    if (!part) continue;
    const tokens = part.split(/\s+/).filter(Boolean);
    const name = tokens[0].toLowerCase();
    if (!/^[a-z0-9-]+$/.test(name)) {
      errors.push(`Invalid CSP directive name "${tokens[0]}" (must match /^[a-z0-9-]+$/)`);
      continue;
    }
    const values = tokens.slice(1);
    if (directives.has(name)) {
      errors.push(`Duplicate CSP directive "${name}"`);
    }
    directives.set(name, values);
  }
  return { directives, errors };
}

function allowedTokensForDirective(
  directiveName,
  allowYoutubeNoCookieFrame = false,
  allowHttpsImages = allowYoutubeNoCookieFrame,
  requiredMap = REQUIRED_WEB_CSP_DIRECTIVES,
) {
  const required = requiredMap.get(directiveName);
  if (required) {
    return new Set(required);
  }
  if (directiveName === "img-src") {
    return allowHttpsImages
      ? new Set(["'self'", "'none'", "data:", "https:"])
      : new Set(["'self'", "'none'", "data:"]);
  }
  if (directiveName === "frame-src" && allowYoutubeNoCookieFrame) {
    return new Set(["'self'", "'none'", ALLOWED_YOUTUBE_NOCOOKIE_ORIGIN]);
  }
  return new Set(["'self'", "'none'"]);
}

/**
 * Validates a Web Companion or Admin Dashboard Content-Security-Policy string
 * (`SEC-P4S6-CODE-04`, `ADR-0006` §9.2, §10.6 & §12.2).
 * Enforces required exact directive sets AND rejects `*`, `http:`, `https:`, `ws:`, `blob:`,
 * `data:` (outside `img-src`), unsafe keywords, and ANY external URL/origin across ALL directives
 * including optional directives (`font-src`, `style-src`, `img-src`, `media-src`, `worker-src`,
 * `manifest-src`, `child-src`, `frame-src`, `form-action`, etc.).
 *
 * When `profile === "admin"` (strictly Caddy `handle_path /admin/*`), enforces strictly:
 * `script-src 'self'` (ZERO `'wasm-unsafe-eval'`), `style-src 'self'`, `img-src 'self' data:`,
 * `connect-src 'self' wss:`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`,
 * `form-action 'self'`, with ZERO `https:` or `frame-src` exceptions.
 */
export function verifyStrictCspValue(
  cspContent,
  {
    contextLabel = "CSP",
    allowYoutubeNoCookieFrame = false,
    allowHttpsImages = allowYoutubeNoCookieFrame,
    profile = "web",
  } = {},
) {
  const isAdminProfile = profile === "admin";
  const requiredDirectives = isAdminProfile
    ? REQUIRED_ADMIN_CSP_DIRECTIVES
    : REQUIRED_WEB_CSP_DIRECTIVES;
  const effectiveAllowYoutube = isAdminProfile ? false : allowYoutubeNoCookieFrame;
  const effectiveAllowHttpsImages = isAdminProfile ? false : allowHttpsImages;

  const errors = [];
  if (typeof cspContent !== "string" || cspContent.trim() === "") {
    return { ok: false, errors: [`${contextLabel}: missing or empty Content-Security-Policy value`] };
  }

  const { directives, errors: parseErrors } = parseCspDirectives(cspContent);
  errors.push(...parseErrors.map((e) => `${contextLabel}: ${e}`));

  for (const [name, vals] of directives.entries()) {
    if (vals.length === 0) {
      errors.push(`${contextLabel}: CSP directive "${name}" must not be empty`);
      continue;
    }

    const allowed = allowedTokensForDirective(
      name,
      effectiveAllowYoutube,
      effectiveAllowHttpsImages,
      requiredDirectives,
    );
    const lowerVals = vals.map((t) => t.toLowerCase());
    if (lowerVals.includes("'none'") && lowerVals.length > 1) {
      errors.push(
        `${contextLabel}: CSP directive "${name}" cannot combine 'none' with other tokens ([${vals.join(" ")}])`,
      );
    }

    for (const tok of vals) {
      const lower = tok.toLowerCase();

      if (FORBIDDEN_UNSAFE_CSP_TOKENS.has(lower)) {
        errors.push(`${contextLabel}: forbidden CSP token ${tok} in directive "${name}"`);
        continue;
      }

      if (isAdminProfile && lower === "'wasm-unsafe-eval'") {
        errors.push(`${contextLabel}: forbidden 'wasm-unsafe-eval' in Admin Dashboard CSP directive "${name}"`);
        continue;
      }

      if (lower === "*" || lower.includes("*")) {
        errors.push(`${contextLabel}: forbidden wildcard token "${tok}" in directive "${name}"`);
        continue;
      }

      if (lower === "http:" || lower.startsWith("http://")) {
        errors.push(`${contextLabel}: forbidden http scheme/origin "${tok}" in directive "${name}"`);
        continue;
      }

      if (lower === "https:" || lower.startsWith("https://")) {
        if (
          effectiveAllowYoutube &&
          name === "frame-src" &&
          lower === ALLOWED_YOUTUBE_NOCOOKIE_ORIGIN
        ) {
          continue;
        }
        if (effectiveAllowHttpsImages && name === "img-src" && lower === "https:") {
          continue;
        }
        errors.push(`${contextLabel}: forbidden https scheme/origin "${tok}" in directive "${name}"`);
        continue;
      }

      if (lower === "ws:" || lower.startsWith("ws://")) {
        errors.push(`${contextLabel}: forbidden insecure ws scheme/origin "${tok}" in directive "${name}"`);
        continue;
      }

      if (lower.startsWith("wss://")) {
        errors.push(`${contextLabel}: forbidden external wss origin "${tok}" in directive "${name}"`);
        continue;
      }

      if (lower === "wss:") {
        if (name !== "connect-src") {
          errors.push(
            `${contextLabel}: forbidden "wss:" scheme in directive "${name}" (permitted strictly in connect-src)`,
          );
        }
        continue;
      }

      if (lower === "blob:" || lower.startsWith("blob:")) {
        errors.push(`${contextLabel}: forbidden "blob:" scheme in directive "${name}"`);
        continue;
      }

      if (lower === "data:" || lower.startsWith("data:")) {
        if (name !== "img-src" || lower !== "data:") {
          errors.push(
            `${contextLabel}: forbidden "data:" scheme in directive "${name}" (permitted strictly as img-src data:)`,
          );
        }
        continue;
      }

      if (lower.startsWith("//")) {
        errors.push(
          `${contextLabel}: forbidden protocol-relative external origin "${tok}" in directive "${name}"`,
        );
        continue;
      }

      if (/^[a-z][a-z0-9+.-]*:/i.test(lower)) {
        errors.push(`${contextLabel}: forbidden external scheme/URL "${tok}" in directive "${name}"`);
        continue;
      }

      if (!allowed.has(lower)) {
        errors.push(
          `${contextLabel}: forbidden or unauthorized token "${tok}" in directive "${name}" (allowed: [${[...allowed].join(" ")}])`,
        );
      }
    }
  }

  for (const [directiveName, expectedTokens] of requiredDirectives.entries()) {
    const actual = directives.get(directiveName);
    if (!actual) {
      errors.push(`${contextLabel}: missing required CSP directive "${directiveName}"`);
      continue;
    }
    const actualNorm = actual.map((t) => t.toLowerCase()).sort();
    const expectedNorm = [...expectedTokens].map((t) => t.toLowerCase()).sort();
    if (
      actualNorm.length !== expectedNorm.length ||
      actualNorm.some((v, idx) => v !== expectedNorm[idx])
    ) {
      errors.push(
        `${contextLabel}: CSP directive "${directiveName}" must be strictly [${expectedTokens.join(" ")}], found [${actual.join(" ")}]`,
      );
    }
  }

  return { ok: errors.length === 0, errors };
}

export function verifyStrictCsp(cleanHtml) {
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

  return verifyStrictCspValue(cspContent, {
    contextLabel: "Web meta CSP",
    allowYoutubeNoCookieFrame: true,
    allowHttpsImages: true,
  });
}

function stripCaddyComments(content) {
  const outLines = [];
  for (const line of content.split(/\r?\n/)) {
    let inDouble = false;
    let cutIdx = line.length;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"' && line[i - 1] !== "\\") {
        inDouble = !inDouble;
      } else if (ch === "#" && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
        cutIdx = i;
        break;
      }
    }
    outLines.push(line.slice(0, cutIdx));
  }
  return outLines.join("\n");
}

function parseCaddySiteBlocks(caddyContent) {
  const stripped = stripCaddyComments(caddyContent);
  const blocks = [];
  let depth = 0;
  let inDouble = false;
  let currentAddress = "";
  let blockBodyStart = -1;
  let headerStart = 0;

  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === '"' && stripped[i - 1] !== "\\") {
      inDouble = !inDouble;
      continue;
    }
    if (inDouble) continue;

    // Skip inline Caddy placeholders such as `{$PCA_RELAY_HOST:default}`, `{path}`, `{re.bud01.1}`
    if (ch === "{" && i + 1 < stripped.length && !/\s/.test(stripped[i + 1])) {
      const closeIdx = stripped.indexOf("}", i + 1);
      if (closeIdx !== -1 && !/[\r\n]/.test(stripped.slice(i + 1, closeIdx))) {
        i = closeIdx;
        continue;
      }
    }

    if (ch === "{") {
      if (depth === 0) {
        currentAddress = stripped.slice(headerStart, i).trim();
        blockBodyStart = i + 1;
      }
      depth += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth < 0) {
        return { blocks: [], errors: ["Malformed Caddyfile: unexpected closing brace '}'"] };
      }
      if (depth === 0) {
        const body = stripped.slice(blockBodyStart, i);
        if (currentAddress !== "") {
          blocks.push({ address: currentAddress, body });
        }
        headerStart = i + 1;
      }
    }
  }

  if (depth !== 0 || inDouble) {
    return { blocks: [], errors: ["Malformed Caddyfile: unclosed brace or quote"] };
  }

  return { blocks, errors: [] };
}

function tokenizeCaddyLine(line) {
  const tokens = [];
  let i = 0;
  const len = line.length;
  while (i < len) {
    while (i < len && /\s/.test(line[i])) i += 1;
    if (i >= len) break;
    if (line[i] === '"') {
      i += 1;
      let buf = "";
      while (i < len && line[i] !== '"') {
        if (line[i] === "\\" && i + 1 < len) {
          buf += line[i + 1];
          i += 2;
        } else {
          buf += line[i];
          i += 1;
        }
      }
      if (i < len && line[i] === '"') i += 1;
      tokens.push(buf);
    } else {
      let start = i;
      while (i < len && !/\s/.test(line[i])) i += 1;
      tokens.push(line.slice(start, i));
    }
  }
  return tokens;
}

function normalizeCaddyStructuralLines(text) {
  let out = "";
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' && text[i - 1] !== "\\") {
      inDouble = !inDouble;
      out += ch;
      continue;
    }
    if (inDouble) {
      out += ch;
      continue;
    }
    // Preserve inline Caddy placeholders (`{path}`, `{re.bud01.1}`, `{$VAR:default}`) and regex quantifiers (`{64}`)
    if (ch === "{" && i + 1 < text.length && !/\s/.test(text[i + 1])) {
      const closeIdx = text.indexOf("}", i + 1);
      if (closeIdx !== -1 && !/[\r\n]/.test(text.slice(i + 1, closeIdx))) {
        out += text.slice(i, closeIdx + 1);
        i = closeIdx;
        continue;
      }
    }
    if (ch === "{") {
      out += "{\n";
    } else if (ch === "}") {
      out += "\n}\n";
    } else {
      out += ch;
    }
  }
  return out;
}

function isCaddyInlineMatcherToken(token) {
  return token === "*" || token.startsWith("/") || token.startsWith("@");
}

function recordCaddyHeaderOp(opTokens, { isGlobal, scope, headers, removedHeaders, allHeaderSettings, allRemovedHeaders }) {
  if (opTokens.length === 0) return;
  const rawField = opTokens[0];
  if (rawField.startsWith("-")) {
    const name = rawField.slice(1).toLowerCase();
    if (!name) return;
    if (isGlobal) removedHeaders.add(name);
    allRemovedHeaders.push({ name, scope, isGlobal });
  } else if (opTokens.length >= 2) {
    const name = rawField.replace(/^[+?>]+/, "").toLowerCase();
    if (!name) return;
    const value = opTokens.slice(1).join(" ");
    if (isGlobal) headers.set(name, value);
    allHeaderSettings.push({ name, value, scope, isGlobal });
  }
}

function extractCaddyHeaders(siteBody) {
  const headers = new Map();
  const removedHeaders = new Set();
  const allHeaderSettings = [];
  const allRemovedHeaders = [];
  const deferredGlobalCspHeaderRemovals = [];
  const lines = normalizeCaddyStructuralLines(siteBody).split(/\r?\n/);

  let braceDepth = 0;
  let activeHeaderBlock = null;
  let activeReverseProxyDepth = null;
  let activeHandlePathAppDepth = null;
  let activeHandlePathAdminDepth = null;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (activeHeaderBlock !== null) {
      if (trimmed === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
        if (braceDepth < activeHeaderBlock.openDepth) {
          if (
            activeHeaderBlock.isGlobal &&
            activeHeaderBlock.hasCsp &&
            activeHeaderBlock.removedNames.length > 0
          ) {
            deferredGlobalCspHeaderRemovals.push(...activeHeaderBlock.removedNames);
          }
          activeHeaderBlock = null;
        }
        continue;
      }
      const tokens = tokenizeCaddyLine(trimmed);
      if (tokens.length > 0) {
        const rawField = tokens[0];
        if (rawField.startsWith("-")) {
          const remName = rawField.slice(1).toLowerCase();
          if (remName) activeHeaderBlock.removedNames.push(remName);
        } else if (tokens.length >= 2) {
          const setName = rawField.replace(/^[+?>]+/, "").toLowerCase();
          if (setName === "content-security-policy") {
            activeHeaderBlock.hasCsp = true;
          }
        }
      }
      recordCaddyHeaderOp(tokens, {
        isGlobal: activeHeaderBlock.isGlobal,
        scope: activeHeaderBlock.scope,
        headers,
        removedHeaders,
        allHeaderSettings,
        allRemovedHeaders,
      });
      continue;
    }

    if (trimmed === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      if (activeReverseProxyDepth !== null && braceDepth < activeReverseProxyDepth) {
        activeReverseProxyDepth = null;
      }
      if (activeHandlePathAppDepth !== null && braceDepth < activeHandlePathAppDepth) {
        activeHandlePathAppDepth = null;
      }
      if (activeHandlePathAdminDepth !== null && braceDepth < activeHandlePathAdminDepth) {
        activeHandlePathAdminDepth = null;
      }
      continue;
    }

    const tokens = tokenizeCaddyLine(trimmed);
    if (tokens.length === 0) continue;

    if (tokens[0] === "header") {
      const isDirectHandlePathApp =
        activeHandlePathAppDepth !== null && braceDepth === activeHandlePathAppDepth;
      const isDirectHandlePathAdmin =
        activeHandlePathAdminDepth !== null && braceDepth === activeHandlePathAdminDepth;
      if (tokens[tokens.length - 1] === "{") {
        const args = tokens.slice(1, -1);
        const matcher = args.length > 0 ? args.join(" ") : null;
        const isGlobal = braceDepth === 0 && (matcher === null || matcher === "*");
        const scope = isGlobal
          ? "global"
          : matcher && matcher !== "*"
            ? `scoped(${matcher})`
            : isDirectHandlePathApp
              ? "handle_path(/app/*)"
              : isDirectHandlePathAdmin
                ? "handle_path(/admin/*)"
                : matcher
                  ? `scoped(${matcher})`
                  : `nested(depth=${braceDepth})`;
        braceDepth += 1;
        activeHeaderBlock = {
          isGlobal,
          scope,
          openDepth: braceDepth,
          hasCsp: false,
          removedNames: [],
        };
        continue;
      }

      const args = tokens.slice(1);
      if (args.length >= 2 && isCaddyInlineMatcherToken(args[0])) {
        const matcher = args[0];
        const isGlobal = braceDepth === 0 && matcher === "*";
        const scope = isGlobal
          ? "global"
          : isDirectHandlePathApp && matcher === "*"
            ? "handle_path(/app/*)"
            : isDirectHandlePathAdmin && matcher === "*"
              ? "handle_path(/admin/*)"
              : `scoped(${matcher})`;
        recordCaddyHeaderOp(args.slice(1), {
          isGlobal,
          scope,
          headers,
          removedHeaders,
          allHeaderSettings,
          allRemovedHeaders,
        });
      } else {
        const isGlobal = braceDepth === 0;
        const scope = isGlobal
          ? "global"
          : isDirectHandlePathApp
            ? "handle_path(/app/*)"
            : isDirectHandlePathAdmin
              ? "handle_path(/admin/*)"
              : `nested(depth=${braceDepth})`;
        recordCaddyHeaderOp(args, {
          isGlobal,
          scope,
          headers,
          removedHeaders,
          allHeaderSettings,
          allRemovedHeaders,
        });
      }
      continue;
    }

    if (tokens[0] === "reverse_proxy" && tokens[tokens.length - 1] === "{") {
      braceDepth += 1;
      activeReverseProxyDepth = braceDepth;
      continue;
    }

    if (activeReverseProxyDepth !== null && tokens[0] === "header_down" && tokens.length >= 2) {
      recordCaddyHeaderOp(tokens.slice(1), {
        isGlobal: false,
        scope: "reverse_proxy(header_down)",
        headers,
        removedHeaders,
        allHeaderSettings,
        allRemovedHeaders,
      });
      continue;
    }

    if (
      braceDepth === 0 &&
      tokens.length === 3 &&
      tokens[0] === "handle_path" &&
      tokens[1] === "/app/*" &&
      tokens[2] === "{"
    ) {
      braceDepth += 1;
      activeHandlePathAppDepth = braceDepth;
      continue;
    }

    if (
      braceDepth === 0 &&
      tokens.length === 3 &&
      tokens[0] === "handle_path" &&
      tokens[1] === "/admin/*" &&
      tokens[2] === "{"
    ) {
      braceDepth += 1;
      activeHandlePathAdminDepth = braceDepth;
      continue;
    }

    if (tokens[tokens.length - 1] === "{") {
      braceDepth += 1;
    }
  }

  return {
    headers,
    removedHeaders,
    allHeaderSettings,
    allRemovedHeaders,
    deferredGlobalCspHeaderRemovals,
  };
}

function extractCaddyNamedMatchers(siteBody) {
  const matcherPaths = new Map();
  const matcherRegexps = new Map();
  const lines = normalizeCaddyStructuralLines(siteBody).split(/\r?\n/);
  let activeMatcher = null;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    const singlePathMatcher = trimmed.match(/^(@[A-Za-z0-9_.-]+)\s+path\s+(.+)$/);
    if (singlePathMatcher) {
      matcherPaths.set(singlePathMatcher[1], tokenizeCaddyLine(singlePathMatcher[2]));
      continue;
    }

    const singleRegexpMatcher = trimmed.match(/^(@[A-Za-z0-9_.-]+)\s+path_regexp\s+(.+)$/);
    if (singleRegexpMatcher) {
      const toks = tokenizeCaddyLine(singleRegexpMatcher[2]);
      const pat = toks.length >= 2 ? toks[1] : toks[0];
      if (pat) matcherRegexps.set(singleRegexpMatcher[1], [pat]);
      continue;
    }

    const blockMatcher = trimmed.match(/^(@[A-Za-z0-9_.-]+)\s*\{$/);
    if (blockMatcher) {
      activeMatcher = blockMatcher[1];
      if (!matcherPaths.has(activeMatcher)) matcherPaths.set(activeMatcher, []);
      if (!matcherRegexps.has(activeMatcher)) matcherRegexps.set(activeMatcher, []);
      continue;
    }

    if (activeMatcher) {
      if (trimmed === "}") {
        activeMatcher = null;
        continue;
      }
      const pathLine = trimmed.match(/^path\s+(.+)$/);
      if (pathLine) {
        matcherPaths.get(activeMatcher).push(...tokenizeCaddyLine(pathLine[1]));
        continue;
      }
      const regexpLine = trimmed.match(/^path_regexp\s+(.+)$/);
      if (regexpLine) {
        const toks = tokenizeCaddyLine(regexpLine[1]);
        const pat = toks.length >= 2 ? toks[1] : toks[0];
        if (pat) matcherRegexps.get(activeMatcher).push(pat);
      }
    }
  }

  return { matcherPaths, matcherRegexps };
}

function extractCaddy404BlockedPatterns(siteBody) {
  const { matcherPaths } = extractCaddyNamedMatchers(siteBody);
  const blockedPatterns = [];
  const lines = normalizeCaddyStructuralLines(siteBody).split(/\r?\n/);

  let activeHandleMatcher = null;
  let handleDepth = 0;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    // Track `handle @matcher { ... respond 404 ... }`
    const handleMatch = trimmed.match(/^handle\s+(@[A-Za-z0-9_.-]+)\s*\{$/);
    if (handleMatch) {
      activeHandleMatcher = handleMatch[1];
      handleDepth = 1;
      continue;
    }
    if (activeHandleMatcher) {
      if (trimmed.endsWith("{")) handleDepth += 1;
      if (/\brespond\s+(?:"[^"]*"\s+)?404\b/.test(trimmed)) {
        const patterns = matcherPaths.get(activeHandleMatcher) || [];
        blockedPatterns.push(...patterns);
      }
      if (trimmed === "}") {
        handleDepth -= 1;
        if (handleDepth <= 0) {
          activeHandleMatcher = null;
          handleDepth = 0;
        }
      }
      continue;
    }

    // Direct inline `respond /path 404`
    const inlineRespond = trimmed.match(/^respond\s+(\/\S+)\s+404\b/);
    if (inlineRespond) {
      blockedPatterns.push(inlineRespond[1]);
    }
  }

  return blockedPatterns;
}

const PROTECTED_INTERNAL_PROBE_PATHS = [
  "/health",
  "/health/live",
  "/health/ready",
  "/healthz",
  "/readyz",
  "/metrics",
];

function caddyPathPatternMatches(pattern, probePath) {
  if (pattern === "*" || pattern === probePath) return true;
  if (pattern.endsWith("*")) {
    const prefix = pattern.slice(0, -1);
    return probePath.startsWith(prefix);
  }
  return false;
}

function caddyHandlePathOverlapsProtected(pattern, protectedPath) {
  if (caddyPathPatternMatches(pattern, protectedPath)) return true;
  const cleanPattern = pattern.endsWith("*") ? pattern.slice(0, -1) : pattern;
  if (cleanPattern === protectedPath || cleanPattern.startsWith(`${protectedPath}/`)) {
    return true;
  }
  return false;
}

function verifyNoProtectedHandlePathOverlap(siteBody, hostLabel) {
  const errors = [];
  const { matcherPaths, matcherRegexps } = extractCaddyNamedMatchers(siteBody);
  const lines = normalizeCaddyStructuralLines(siteBody).split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const tokens = tokenizeCaddyLine(trimmed);
    if (tokens[0] !== "handle_path") continue;

    const matcherArgs = tokens[tokens.length - 1] === "{" ? tokens.slice(1, -1) : tokens.slice(1);
    if (matcherArgs.length === 0) {
      errors.push(`${hostLabel}: unbounded handle_path overlaps protected internal routes (/health, /healthz, /readyz, /metrics)`);
      continue;
    }

    for (const matcher of matcherArgs) {
      const patterns = matcher.startsWith("@") ? (matcherPaths.get(matcher) || []) : [matcher];
      const regexps = matcher.startsWith("@") ? (matcherRegexps.get(matcher) || []) : [];

      for (const pat of patterns) {
        for (const protectedPath of PROTECTED_INTERNAL_PROBE_PATHS) {
          if (caddyHandlePathOverlapsProtected(pat, protectedPath)) {
            errors.push(
              `${hostLabel}: handle_path matcher "${matcher}" (pattern "${pat}") overlaps protected internal path "${protectedPath}"`,
            );
            break;
          }
        }
      }

      for (const rxSrc of regexps) {
        try {
          const rx = new RegExp(rxSrc);
          for (const protectedPath of PROTECTED_INTERNAL_PROBE_PATHS) {
            if (rx.test(protectedPath)) {
              errors.push(
                `${hostLabel}: handle_path regexp matcher "${matcher}" (/${rxSrc}/) overlaps protected internal path "${protectedPath}"`,
              );
              break;
            }
          }
        } catch {
          errors.push(
            `${hostLabel}: handle_path regexp matcher "${matcher}" has unparseable pattern "${rxSrc}"`,
          );
        }
      }
    }
  }

  return errors;
}

function isPathBlocked404(blockedPatterns, probePath) {
  return blockedPatterns.some((pat) => caddyPathPatternMatches(pat, probePath));
}

function verifyIsolatedMediaCsp(cspValue, label) {
  const errors = [];
  if (!cspValue) {
    return [`${label}: isolated media host missing required Content-Security-Policy`];
  }
  const { directives, errors: parseErrors } = parseCspDirectives(cspValue);
  errors.push(...parseErrors.map((e) => `${label}: media CSP ${e}`));

  const defaultSrc = directives.get("default-src");
  if (!defaultSrc || defaultSrc.length !== 1 || defaultSrc[0].toLowerCase() !== "'none'") {
    errors.push(
      `${label}: isolated media CSP must enforce default-src 'none' (found "${cspValue}")`,
    );
  }
  if (!directives.has("sandbox") || (directives.get("sandbox") || []).length !== 0) {
    errors.push(
      `${label}: isolated media CSP must enforce valueless "sandbox" directive (found "${cspValue}")`,
    );
  }
  for (const key of directives.keys()) {
    if (key !== "default-src" && key !== "sandbox") {
      errors.push(`${label}: unexpected extra directive "${key}" in isolated media CSP`);
    }
  }
  return errors;
}

function verifyTlsAndHsts(siteBody, headers, hostLabel) {
  const errors = [];
  const tlsMatch = siteBody.match(/\btls\s*\{([\s\S]*?)\}/);
  if (!tlsMatch) {
    errors.push(`${hostLabel}: missing explicit tls { protocols tls1.2 tls1.3 } block`);
  } else {
    const protoLine = tlsMatch[1].match(/\bprotocols\s+([^\r\n]+)/);
    if (!protoLine) {
      errors.push(`${hostLabel}: tls block missing explicit protocols directive`);
    } else {
      const protos = protoLine[1].trim().toLowerCase().split(/\s+/);
      if (
        protos.length !== 2 ||
        protos[0] !== "tls1.2" ||
        protos[1] !== "tls1.3"
      ) {
        errors.push(
          `${hostLabel}: tls protocols must be strictly "tls1.2 tls1.3" (found "${protoLine[1].trim()}")`,
        );
      }
    }
  }

  const hsts = headers.get("strict-transport-security") || "";
  const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
  if (!maxAgeMatch || Number.parseInt(maxAgeMatch[1], 10) < 31536000 || !/includeSubDomains/i.test(hsts)) {
    errors.push(
      `${hostLabel}: Strict-Transport-Security must enforce max-age>=31536000; includeSubDomains (found "${hsts}")`,
    );
  }
  return errors;
}

/**
 * Validates `infra/caddy/Caddyfile` and `infra/caddy/Caddyfile.local` security invariants (`OPS-P4S6-04` #1):
 * - Primary relay + Web Companion strict HTTP CSP (`frame-ancestors 'none'`, zero wildcards/unsafe-eval/unsafe-inline)
 * - `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`
 * - TLS 1.2/1.3 & HSTS on Production/Staging Caddyfile
 * - External `404` blocks on `/health*`, `/healthz`, `/readyz`, `/metrics`, and `/blossom/*` on relay host
 * - Isolated Blossom media origin (`Content-Security-Policy: default-src 'none'; sandbox`, `nosniff`, `no-referrer`,
 *   preserving upstream `Cache-Control` & `Content-Disposition`, external `404` on relay/API/probe/metrics routes).
 */
export function verifyCaddySecurityHeaders(
  caddyContent,
  { requireTlsAndHsts = true, label = "Caddyfile" } = {},
) {
  const { blocks, errors } = parseCaddySiteBlocks(caddyContent);
  if (errors.length > 0) {
    return { ok: false, errors: errors.map((e) => `${label}: ${e}`) };
  }

  const primaryBlocks = blocks.filter(
    (b) =>
      (/PCA_RELAY_HOST/i.test(b.address) || /(?:^|\s):8080(?:\s|$)/.test(b.address)) &&
      !/PCA_MEDIA_HOST/i.test(b.address),
  );
  const mediaBlocks = blocks.filter(
    (b) => /PCA_MEDIA_HOST/i.test(b.address) || /(?:^|\s):8081(?:\s|$)/.test(b.address),
  );

  if (primaryBlocks.length !== 1) {
    errors.push(
      `${label}: expected strictly 1 primary relay+web site block, found ${primaryBlocks.length}`,
    );
  }
  if (mediaBlocks.length !== 1) {
    errors.push(
      `${label}: expected strictly 1 isolated Blossom media site block, found ${mediaBlocks.length}`,
    );
  }

  if (primaryBlocks.length === 1) {
    const primary = primaryBlocks[0];
    const pLabel = `${label} [primary ${primary.address}]`;
    const {
      headers,
      removedHeaders,
      allHeaderSettings,
      allRemovedHeaders,
      deferredGlobalCspHeaderRemovals,
    } = extractCaddyHeaders(primary.body);

    if (deferredGlobalCspHeaderRemovals.length > 0) {
      errors.push(
        `${pLabel}: site-level header { ... } block containing Content-Security-Policy must NOT include deletion op(s) (${deferredGlobalCspHeaderRemovals.map((n) => `-${n}`).join(", ")}); Caddy v2 auto-defers deletion blocks and would overwrite handle_path /app/* CSP — use standalone "header -Server"`,
      );
    }
    if (!removedHeaders.has("server")) {
      errors.push(`${pLabel}: missing global "header -Server" directive to strip Server banner`);
    }

    const csp = headers.get("content-security-policy") || "";
    const cspCheck = verifyStrictCspValue(csp, {
      contextLabel: `${pLabel} HTTP CSP`,
      allowYoutubeNoCookieFrame: false,
      allowHttpsImages: false,
    });
    errors.push(...cspCheck.errors);

    // Validate EVERY Content-Security-Policy, Referrer-Policy & X-Content-Type-Options across global AND scoped blocks
    let hasAppScopedCsp = false;
    let hasAdminScopedCsp = false;
    for (const entry of allHeaderSettings) {
      if (entry.name === "content-security-policy" && !entry.isGlobal) {
        const isAppScope = entry.scope === "handle_path(/app/*)";
        const isAdminScope = entry.scope === "handle_path(/admin/*)";
        if (isAppScope) {
          hasAppScopedCsp = true;
        }
        if (isAdminScope) {
          hasAdminScopedCsp = true;
        }
        const scopedCheck = verifyStrictCspValue(entry.value, {
          contextLabel: `${pLabel} [${entry.scope}] HTTP CSP`,
          allowYoutubeNoCookieFrame: isAppScope,
          allowHttpsImages: isAppScope,
          profile: isAdminScope ? "admin" : "web",
        });
        errors.push(...scopedCheck.errors);
      } else if (entry.name === "referrer-policy" && !entry.isGlobal && entry.value.toLowerCase() !== "no-referrer") {
        errors.push(`${pLabel} [${entry.scope}]: scoped Referrer-Policy must remain strictly "no-referrer"`);
      } else if (entry.name === "x-content-type-options" && !entry.isGlobal && entry.value.toLowerCase() !== "nosniff") {
        errors.push(`${pLabel} [${entry.scope}]: scoped X-Content-Type-Options must remain strictly "nosniff"`);
      }
    }

    const protectedHeaderRemovals = new Set([
      "content-security-policy",
      "referrer-policy",
      "x-content-type-options",
      "permissions-policy",
      ...(requireTlsAndHsts ? ["strict-transport-security"] : []),
    ]);
    for (const rem of allRemovedHeaders) {
      if (protectedHeaderRemovals.has(rem.name)) {
        errors.push(`${pLabel} [${rem.scope}]: forbidden removal of required security header "${rem.name}"`);
      }
    }

    if ((headers.get("referrer-policy") || "").toLowerCase() !== "no-referrer") {
      errors.push(`${pLabel}: Referrer-Policy must be strictly "no-referrer"`);
    }
    if ((headers.get("x-content-type-options") || "").toLowerCase() !== "nosniff") {
      errors.push(`${pLabel}: X-Content-Type-Options must be strictly "nosniff"`);
    }
    const permPolicy = (headers.get("permissions-policy") || "").toLowerCase();
    for (const feature of ["geolocation=()", "microphone=()", "camera=()"]) {
      if (!permPolicy.includes(feature)) {
        errors.push(`${pLabel}: Permissions-Policy must disable ${feature}`);
      }
    }

    if (requireTlsAndHsts) {
      errors.push(...verifyTlsAndHsts(primary.body, headers, pLabel));
    }

    errors.push(...verifyNoProtectedHandlePathOverlap(primary.body, pLabel));

    const blocked404 = extractCaddy404BlockedPatterns(primary.body);
    for (const probePath of [
      "/health/live",
      "/health/ready",
      "/healthz",
      "/readyz",
      "/metrics",
      "/blossom/upload",
      "/blossom/0000000000000000000000000000000000000000000000000000000000000000",
    ]) {
      if (!isPathBlocked404(blocked404, probePath)) {
        errors.push(`${pLabel}: missing external 404 block for "${probePath}"`);
      }
    }

    if (!/handle_path\s+\/app\/\*/.test(primary.body) || !/root\s+\*\s+\/srv\/web/.test(primary.body)) {
      errors.push(`${pLabel}: missing Web Companion static /app/* -> /srv/web handler`);
    } else if (!hasAppScopedCsp) {
      errors.push(`${pLabel}: handle_path /app/* missing required scoped Content-Security-Policy header`);
    }
    if (!/handle_path\s+\/admin\/\*/.test(primary.body) || !/root\s+\*\s+\/srv\/admin/.test(primary.body)) {
      errors.push(`${pLabel}: missing Admin Dashboard static /admin/* -> /srv/admin handler`);
    } else if (!hasAdminScopedCsp) {
      errors.push(`${pLabel}: handle_path /admin/* missing required scoped Admin Content-Security-Policy header`);
    }
    if (!/reverse_proxy\s+relay-server:8080/.test(primary.body)) {
      errors.push(`${pLabel}: missing reverse_proxy relay-server:8080 upstream`);
    }
  }

  if (mediaBlocks.length === 1) {
    const media = mediaBlocks[0];
    const mLabel = `${label} [media ${media.address}]`;
    const { headers, removedHeaders, allHeaderSettings, allRemovedHeaders } = extractCaddyHeaders(media.body);

    errors.push(...verifyIsolatedMediaCsp(headers.get("content-security-policy"), mLabel));

    // Validate EVERY Content-Security-Policy & forbid ANY Cache-Control / Content-Disposition override across global AND scoped blocks
    for (const entry of allHeaderSettings) {
      if (entry.name === "content-security-policy" && !entry.isGlobal) {
        errors.push(...verifyIsolatedMediaCsp(entry.value, `${mLabel} [${entry.scope}]`));
      } else if (entry.name === "referrer-policy" && !entry.isGlobal && entry.value.toLowerCase() !== "no-referrer") {
        errors.push(`${mLabel} [${entry.scope}]: scoped Referrer-Policy must remain strictly "no-referrer"`);
      } else if (entry.name === "x-content-type-options" && !entry.isGlobal && entry.value.toLowerCase() !== "nosniff") {
        errors.push(`${mLabel} [${entry.scope}]: scoped X-Content-Type-Options must remain strictly "nosniff"`);
      } else if (entry.name === "cache-control") {
        errors.push(
          `${mLabel} [${entry.scope}]: must preserve upstream Cache-Control (do not override or strip private, no-store)`,
        );
      } else if (entry.name === "content-disposition") {
        errors.push(
          `${mLabel} [${entry.scope}]: must preserve upstream Content-Disposition (do not override or strip attachment)`,
        );
      }
    }

    const protectedMediaRemovals = new Set([
      "content-security-policy",
      "referrer-policy",
      "x-content-type-options",
      ...(requireTlsAndHsts ? ["strict-transport-security"] : []),
    ]);
    for (const rem of allRemovedHeaders) {
      if (rem.name === "cache-control") {
        errors.push(
          `${mLabel} [${rem.scope}]: must preserve upstream Cache-Control (do not override or strip private, no-store)`,
        );
      } else if (rem.name === "content-disposition") {
        errors.push(
          `${mLabel} [${rem.scope}]: must preserve upstream Content-Disposition (do not override or strip attachment)`,
        );
      } else if (protectedMediaRemovals.has(rem.name)) {
        errors.push(`${mLabel} [${rem.scope}]: forbidden removal of required security header "${rem.name}"`);
      }
    }

    if ((headers.get("referrer-policy") || "").toLowerCase() !== "no-referrer") {
      errors.push(`${mLabel}: Referrer-Policy must be strictly "no-referrer"`);
    }
    if ((headers.get("x-content-type-options") || "").toLowerCase() !== "nosniff") {
      errors.push(`${mLabel}: X-Content-Type-Options must be strictly "nosniff"`);
    }
    if (
      (headers.has("cache-control") || removedHeaders.has("cache-control")) &&
      !errors.some((e) => e.includes("Cache-Control"))
    ) {
      errors.push(
        `${mLabel}: must preserve upstream Cache-Control (do not override or strip private, no-store)`,
      );
    }
    if (
      (headers.has("content-disposition") || removedHeaders.has("content-disposition")) &&
      !errors.some((e) => e.includes("Content-Disposition"))
    ) {
      errors.push(
        `${mLabel}: must preserve upstream Content-Disposition (do not override or strip attachment)`,
      );
    }

    if (requireTlsAndHsts) {
      errors.push(...verifyTlsAndHsts(media.body, headers, mLabel));
    }

    errors.push(...verifyNoProtectedHandlePathOverlap(media.body, mLabel));

    const blocked404 = extractCaddy404BlockedPatterns(media.body);
    for (const probePath of [
      "/ws",
      "/api/v1/handles/alice",
      "/tiles/15/1/2.png",
      "/health/live",
      "/health/ready",
      "/healthz",
      "/readyz",
      "/metrics",
      "/app/index.html",
      "/admin",
      "/admin/index.html",
    ]) {
      if (!isPathBlocked404(blocked404, probePath)) {
        errors.push(`${mLabel}: missing external 404 block for non-Blossom route "${probePath}"`);
      }
    }

    if (!/reverse_proxy\s+relay-server:8080/.test(media.body)) {
      errors.push(`${mLabel}: missing reverse_proxy relay-server:8080 upstream`);
    }
  }

  return { ok: errors.length === 0, errors };
}

export function verifyRepoCaddyfiles(repoRoot) {
  const targets = [
    { rel: "infra/caddy/Caddyfile", requireTlsAndHsts: true },
    { rel: "infra/caddy/Caddyfile.local", requireTlsAndHsts: false },
  ];
  const errors = [];
  const checked = [];

  for (const target of targets) {
    const fullPath = path.join(repoRoot, target.rel);
    if (!fs.existsSync(fullPath)) {
      errors.push(`Missing required hardened Caddy edge config: ${target.rel}`);
      continue;
    }
    const content = fs.readFileSync(fullPath, "utf8");
    const res = verifyCaddySecurityHeaders(content, {
      requireTlsAndHsts: target.requireTlsAndHsts,
      label: target.rel,
    });
    checked.push(target.rel);
    errors.push(...res.errors);
  }

  return { ok: errors.length === 0, checked, errors };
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

function walkAllFiles(dirPath, out = []) {
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walkAllFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

const ADMIN_FORBIDDEN_PATTERNS = [
  { label: "DOM-XSS sink innerHTML", re: /\binnerHTML\b/ },
  { label: "DOM-XSS sink outerHTML", re: /\bouterHTML\b/ },
  { label: "DOM-XSS sink insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
  { label: "DOM-XSS sink document.write", re: /\bdocument\.write\b/ },
  { label: "DOM-XSS sink eval(", re: /\beval\s*\(/ },
  { label: "DOM-XSS sink new Function", re: /\bnew\s+Function\b/ },
  { label: "DOM-XSS sink javascript:", re: /javascript:/i },
  { label: "Browser storage API localStorage (OQ-008)", re: /\blocalStorage\b/ },
  { label: "Browser storage API sessionStorage (OQ-008)", re: /\bsessionStorage\b/ },
  { label: "Browser storage API indexedDB (OQ-008)", re: /\bindexedDB\b/ },
  { label: "Browser cookie API document.cookie (OQ-008)", re: /\bdocument\.cookie\b/ },
];

function verifyAdminStylesheetLinksSri(cleanHtml, resolvedAdminDir) {
  const errors = [];
  const verifiedStylesheets = [];
  const linkRe = /<link\b([^>]*)>/gi;

  let m;
  while ((m = linkRe.exec(cleanHtml)) !== null) {
    const attrs = parseHtmlAttributes(m[1]);
    const relTokens = (attrs.get("rel") || "")
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (!relTokens.includes("stylesheet")) {
      continue;
    }

    const href = (attrs.get("href") || "").trim();
    if (!isLocalRelativeAssetPath(href)) {
      errors.push(
        `apps/admin_web/index.html: <link rel="stylesheet"> has missing, external, or non-relative href="${href}"`,
      );
      continue;
    }

    const assetPath = path.resolve(resolvedAdminDir, href);
    const adminPrefix = resolvedAdminDir.endsWith(path.sep)
      ? resolvedAdminDir
      : `${resolvedAdminDir}${path.sep}`;
    if (!assetPath.toLowerCase().startsWith(adminPrefix.toLowerCase())) {
      errors.push(`apps/admin_web/index.html: stylesheet href="${href}" escapes apps/admin_web root`);
      continue;
    }
    if (!fs.existsSync(assetPath) || !fs.statSync(assetPath).isFile()) {
      errors.push(`apps/admin_web/index.html: stylesheet asset not found on disk: ${href}`);
      continue;
    }

    const crossorigin = (attrs.get("crossorigin") || "").trim().toLowerCase();
    if (crossorigin !== "anonymous") {
      errors.push(
        `apps/admin_web/index.html: stylesheet "${href}" missing required crossorigin="anonymous" (found "${crossorigin}")`,
      );
    }

    const integrity = (attrs.get("integrity") || "").trim();
    if (!SHA384_SRI_RE.test(integrity)) {
      errors.push(
        `apps/admin_web/index.html: stylesheet "${href}" has missing or malformed SHA-384 integrity attribute ("${integrity}")`,
      );
      continue;
    }

    const actualSri = computeSha384Sri(fs.readFileSync(assetPath));
    if (integrity !== actualSri) {
      errors.push(
        `apps/admin_web/index.html: stylesheet "${href}" SHA-384 SRI mismatch: index.html has ${integrity}, disk is ${actualSri}`,
      );
      continue;
    }

    verifiedStylesheets.push({ href, integrity });
  }

  return { ok: errors.length === 0, verifiedStylesheets, errors };
}

/**
 * Verifies the self-hosted Admin Dashboard static bundle at `<repoRoot>/apps/admin_web`
 * (`SEC-SE-04`, `ADR-0006` §12.2):
 * - Every `<link rel="stylesheet">` and `<script>` uses a local relative path, `crossorigin="anonymous"`,
 *   and exact matching SHA-384 `integrity` digest against on-disk bytes.
 * - `<meta http-equiv="Content-Security-Policy">` strictly satisfies the `/admin/*` profile
 *   (`script-src 'self'` with ZERO `'wasm-unsafe-eval'`, `img-src 'self' data:`, `form-action 'self'`,
 *   `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`).
 * - `<meta name="referrer" content="no-referrer">` present.
 * - Zero inline `<script>` / `<style>` / `on*=` attributes in `index.html`.
 * - Zero DOM-XSS sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`,
 *   `new Function`, `javascript:`) and zero browser storage APIs (`localStorage`, `sessionStorage`,
 *   `indexedDB`, `document.cookie`) across all files under `apps/admin_web/**`.
 */
export function verifyAdminWebBundle(repoRoot) {
  const adminDir = path.resolve(repoRoot, "apps", "admin_web");
  const indexPath = path.join(adminDir, "index.html");
  const errors = [];

  if (!fs.existsSync(adminDir) || !fs.statSync(adminDir).isDirectory()) {
    return {
      ok: false,
      verifiedScripts: [],
      verifiedStylesheets: [],
      scannedFiles: 0,
      errors: [`Missing apps/admin_web directory at ${adminDir}`],
    };
  }
  if (!fs.existsSync(indexPath) || !fs.statSync(indexPath).isFile()) {
    return {
      ok: false,
      verifiedScripts: [],
      verifiedStylesheets: [],
      scannedFiles: 0,
      errors: [`Missing apps/admin_web/index.html at ${indexPath}`],
    };
  }

  const html = fs.readFileSync(indexPath, "utf8");
  if (html.includes(PLACEHOLDER_TOKEN)) {
    errors.push(`Unresolved ${PLACEHOLDER_TOKEN} placeholder remains in apps/admin_web/index.html`);
  }

  const cleanHtml = html.replace(/<!--[\s\S]*?-->/g, "");

  // 1. Strict `/admin/*` <meta http-equiv="Content-Security-Policy"> (ZERO 'wasm-unsafe-eval', ZERO https: img-src)
  const metaRe = /<meta\b([^>]*)>/gi;
  const cspValues = [];
  let metaMatch;
  while ((metaMatch = metaRe.exec(cleanHtml)) !== null) {
    const attrs = parseHtmlAttributes(metaMatch[1]);
    if ((attrs.get("http-equiv") || "").trim().toLowerCase() === "content-security-policy") {
      cspValues.push((attrs.get("content") || "").trim());
    }
  }
  if (cspValues.length !== 1) {
    errors.push(
      `apps/admin_web/index.html: expected strictly 1 <meta http-equiv="Content-Security-Policy">, found ${cspValues.length}`,
    );
  } else {
    const cspRes = verifyStrictCspValue(cspValues[0], {
      contextLabel: "apps/admin_web/index.html",
      profile: "admin",
    });
    errors.push(...cspRes.errors);
  }

  // 2. Strict <meta name="referrer" content="no-referrer">
  const refRes = verifyStrictReferrer(cleanHtml);
  errors.push(...refRes.errors.map((e) => `apps/admin_web/index.html: ${e}`));

  // 3. Zero inline <style> tags and zero inline `on*=` event handler attributes in index.html
  if (/<style\b/i.test(cleanHtml)) {
    errors.push("apps/admin_web/index.html: forbidden inline <style> tag detected");
  }
  const tagRe = /<[A-Za-z][A-Za-z0-9-]*\b([^>]*)>/g;
  let tagMatch;
  while ((tagMatch = tagRe.exec(cleanHtml)) !== null) {
    const attrs = parseHtmlAttributes(tagMatch[1]);
    for (const attrName of attrs.keys()) {
      if (/^on[a-z]/i.test(attrName)) {
        errors.push(`apps/admin_web/index.html: forbidden inline event handler attribute "${attrName}="`);
      }
    }
  }

  // 4. Local relative `<script>` SHA-384 SRI & zero inline scripts
  const scriptRes = verifyAllScriptTagsSri(cleanHtml, adminDir);
  errors.push(...scriptRes.errors.map((e) => `apps/admin_web/index.html: ${e}`));

  // 5. Local relative `<link rel="stylesheet">` SHA-384 SRI
  const styleRes = verifyAdminStylesheetLinksSri(cleanHtml, adminDir);
  errors.push(...styleRes.errors);

  // 6. Recursive DOM-XSS sink & browser storage API audit across ALL files in apps/admin_web/**
  const files = walkAllFiles(adminDir);
  for (const fullPath of files) {
    const rel = path.relative(adminDir, fullPath).replace(/\\/g, "/");
    const content = fs.readFileSync(fullPath, "utf8");
    for (const pat of ADMIN_FORBIDDEN_PATTERNS) {
      if (pat.re.test(content)) {
        errors.push(`apps/admin_web/${rel}: forbidden ${pat.label}`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    verifiedScripts: scriptRes.verifiedScripts,
    verifiedStylesheets: styleRes.verifiedStylesheets,
    scannedFiles: files.length,
    errors,
  };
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

  // Check 3: Strict CSP (SEC-P4S6-CODE-04 across ALL directives, zero wildcards/external origins/unsafe-eval)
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
  let skipCaddy = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--dir") {
      if (i + 1 >= argv.length) throw new Error("--dir requires a path argument");
      dir = argv[++i];
    } else if (arg === "--verify-only") {
      verifyOnly = true;
    } else if (arg === "--skip-caddy") {
      skipCaddy = true;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return { dir, verifyOnly, skipCaddy };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMain) {
  try {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    const { dir, verifyOnly, skipCaddy } = parseCliArgs(process.argv.slice(2));
    const res = stampAndVerifyWebBuild(dir, { verifyOnly, repoRoot });
    const caddyRes = skipCaddy ? { ok: true, checked: [], errors: [] } : verifyRepoCaddyfiles(repoRoot);
    const hasAdminBundle = fs.existsSync(path.join(repoRoot, "apps", "admin_web", "index.html"));
    const adminRes = hasAdminBundle
      ? verifyAdminWebBundle(repoRoot)
      : { ok: true, verifiedScripts: [], verifiedStylesheets: [], scannedFiles: 0, errors: [] };

    const allErrors = [...res.errors, ...caddyRes.errors, ...adminRes.errors];
    if (allErrors.length > 0) {
      for (const err of allErrors) {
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
      "PASS [Web CSP & Referrer (SEC-P4S6-CODE-04, ADR-0006 §9.2)]: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' wss:; optional narrow frame-src https://www.youtube-nocookie.com (Web Companion only); object-src 'none'; base-uri 'none'; frame-ancestors 'none'; 0 wildcards/unauthorized origins across all directives; referrer=no-referrer",
    );
    console.log(
      `PASS [Offline Sovereignty]: useLocalCanvasKit=true + local canvaskit.wasm + 0 unauthorized external CDN URLs across ${res.scannedFiles} build/web/**/*.{js,html} files`,
    );
    for (const note of res.sdkDeadBranchNotes) {
      console.log(`  INFO [Flutter SDK guarded fallback]: ${note}`);
    }
    if (!skipCaddy) {
      console.log(
        `PASS [Caddy Edge Headers & Isolation (OPS-P4S6-04 #1)]: verified ${caddyRes.checked.join(", ")} (HTTP CSP frame-ancestors 'none', Referrer-Policy no-referrer, nosniff, isolated media sandbox, external 404 probe/metrics blocks)`,
      );
    }
    if (hasAdminBundle) {
      console.log(
        `PASS [Admin Web Bundle (SEC-SE-04, ADR-0006 §12.2)]: verified ${adminRes.verifiedStylesheets.length} stylesheet + ${adminRes.verifiedScripts.length} script SHA-384 SRI tags, strict /admin/* CSP, 0 inline scripts/styles/handlers, 0 DOM-XSS sinks, 0 browser storage APIs across ${adminRes.scannedFiles} files`,
      );
    }
    process.exit(0);
  } catch (err) {
    console.error(`FATAL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
