#!/usr/bin/env node
/**
 * Kijiji Admin Web Dashboard — Build-Time SHA-384 SRI Stamper & Verifier
 *
 * Computes SHA-384 Subresource Integrity hashes for every local <link rel="stylesheet">
 * and <script src="..."> asset referenced by apps/admin_web/index.html, stamping or
 * verifying `integrity="sha384-..."` and `crossorigin="anonymous"`.
 *
 * Usage:
 *   node scripts/build_admin_web_sri.mjs [--dir apps/admin_web] [--verify-only]
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SHA384_SRI_RE = /^sha384-[A-Za-z0-9+/=]{64}$/;
const CRLF_BYTES = Buffer.from("\r\n");

export function computeSha384Sri(bytes) {
  return `sha384-${crypto.createHash("sha384").update(bytes).digest("base64")}`;
}

function assertLfOnlyBytes(bytes, assetLabel) {
  if (bytes.includes(CRLF_BYTES)) {
    throw new Error(
      `CRLF (\\r\\n) line endings detected in "${assetLabel}" — strict LF (\\n) is required to preserve SHA-384 SRI integrity`,
    );
  }
}

function isLocalRelativeAssetPath(assetPath) {
  if (!assetPath || typeof assetPath !== "string") return false;
  const trimmed = assetPath.trim();
  if (!trimmed) return false;
  if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(trimmed)) return false;
  if (trimmed.startsWith("/") || trimmed.includes("\\")) return false;
  const segments = trimmed.split("/");
  if (segments.some((seg) => seg === ".." || seg === "." || seg === "")) return false;
  return true;
}

function parseAttributes(attrText) {
  const attrs = new Map();
  const re = /([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrText)) !== null) {
    const name = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? "";
    attrs.set(name, val);
  }
  return attrs;
}

function resolveLocalAsset(adminDir, relPath) {
  if (!isLocalRelativeAssetPath(relPath)) {
    throw new Error(`Refusing non-relative or external asset path: "${relPath}"`);
  }
  const resolvedRoot = path.resolve(adminDir);
  const fullPath = path.resolve(resolvedRoot, relPath);
  const rootPrefix = resolvedRoot.endsWith(path.sep) ? resolvedRoot : `${resolvedRoot}${path.sep}`;
  if (!fullPath.toLowerCase().startsWith(rootPrefix.toLowerCase())) {
    throw new Error(`Asset path escapes admin_web directory: "${relPath}"`);
  }
  if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    throw new Error(`Referenced admin_web asset missing on disk: "${relPath}"`);
  }
  return fullPath;
}

function upsertAttribute(tagSource, attrName, attrValue) {
  const existingRe = new RegExp(`(\\b${attrName}\\s*=\\s*)(?:"[^"]*"|'[^']*'|[^\\s"'=<>` + "`" + `]+)`, "i");
  if (existingRe.test(tagSource)) {
    return tagSource.replace(existingRe, `$1"${attrValue}"`);
  }
  return tagSource.replace(/\s*(\/?>)$/, ` ${attrName}="${attrValue}"$1`);
}

export function stampOrVerifyAdminWebSri(adminDir, { verifyOnly = false } = {}) {
  const resolvedDir = path.resolve(adminDir);
  const indexPath = path.join(resolvedDir, "index.html");
  if (!fs.existsSync(indexPath)) {
    return { ok: false, stamped: false, assets: [], errors: [`Missing ${indexPath}`] };
  }

  const originalHtmlBytes = fs.readFileSync(indexPath);
  const errors = [];
  const assets = [];

  if (originalHtmlBytes.includes(CRLF_BYTES)) {
    errors.push(
      'CRLF (\\r\\n) line endings detected in "index.html" — strict LF (\\n) is required to preserve SHA-384 SRI integrity',
    );
  }

  const originalHtml = originalHtmlBytes.toString("utf8");
  let updatedHtml = originalHtml;

  // 1. Process every <link ...> with rel="stylesheet"
  updatedHtml = updatedHtml.replace(/<link\b[^>]*>/gi, (tag) => {
    const attrs = parseAttributes(tag.slice(5, -1));
    const rel = (attrs.get("rel") || "").trim().toLowerCase();
    if (rel !== "stylesheet") return tag;

    const href = (attrs.get("href") || "").trim();
    try {
      const fullPath = resolveLocalAsset(resolvedDir, href);
      const assetBytes = fs.readFileSync(fullPath);
      assertLfOnlyBytes(assetBytes, href);
      const actualSri = computeSha384Sri(assetBytes);
      const existingSri = (attrs.get("integrity") || "").trim();
      const existingCors = (attrs.get("crossorigin") || "").trim().toLowerCase();

      if (verifyOnly) {
        if (!SHA384_SRI_RE.test(existingSri) || existingSri !== actualSri) {
          errors.push(`Stylesheet "${href}" SRI mismatch: index.html has "${existingSri}", expected "${actualSri}"`);
        }
        if (existingCors !== "anonymous") {
          errors.push(`Stylesheet "${href}" missing crossorigin="anonymous"`);
        }
      }
      assets.push({ kind: "stylesheet", path: href, integrity: actualSri });
      let nextTag = upsertAttribute(tag, "integrity", actualSri);
      nextTag = upsertAttribute(nextTag, "crossorigin", "anonymous");
      return nextTag;
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
      return tag;
    }
  });

  // 2. Process every <script ...>...</script>
  updatedHtml = updatedHtml.replace(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi, (fullTag, attrText, body) => {
    if (body.trim() !== "") {
      errors.push("Forbidden inline <script> body detected in apps/admin_web/index.html");
      return fullTag;
    }
    const attrs = parseAttributes(attrText);
    const src = (attrs.get("src") || "").trim();
    try {
      const fullPath = resolveLocalAsset(resolvedDir, src);
      const assetBytes = fs.readFileSync(fullPath);
      assertLfOnlyBytes(assetBytes, src);
      const actualSri = computeSha384Sri(assetBytes);
      const existingSri = (attrs.get("integrity") || "").trim();
      const existingCors = (attrs.get("crossorigin") || "").trim().toLowerCase();

      if (verifyOnly) {
        if (!SHA384_SRI_RE.test(existingSri) || existingSri !== actualSri) {
          errors.push(`Script "${src}" SRI mismatch: index.html has "${existingSri}", expected "${actualSri}"`);
        }
        if (existingCors !== "anonymous") {
          errors.push(`Script "${src}" missing crossorigin="anonymous"`);
        }
      }
      assets.push({ kind: "script", path: src, integrity: actualSri });
      const openTag = `<script${attrText}>`;
      let nextOpen = upsertAttribute(openTag, "integrity", actualSri);
      nextOpen = upsertAttribute(nextOpen, "crossorigin", "anonymous");
      return `${nextOpen}</script>`;
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
      return fullTag;
    }
  });

  if (assets.length === 0) {
    errors.push("No local stylesheet or script tags found in apps/admin_web/index.html");
  }

  let stamped = false;
  if (!verifyOnly && errors.length === 0 && updatedHtml !== originalHtml) {
    fs.writeFileSync(indexPath, updatedHtml, "utf8");
    stamped = true;
  }

  // Final check: zero PLACEHOLDER markers remain
  const finalHtml = verifyOnly ? originalHtml : fs.readFileSync(indexPath, "utf8");
  if (finalHtml.includes("sha384-PLACEHOLDER")) {
    errors.push("Unresolved sha384-PLACEHOLDER token remains in apps/admin_web/index.html");
  }

  return { ok: errors.length === 0, stamped, assets, errors };
}

function parseCliArgs(argv) {
  let dir = path.join("apps", "admin_web");
  let verifyOnly = false;
  for (let i = 0; i < argv.length; i += 1) {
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
    const { dir, verifyOnly } = parseCliArgs(process.argv.slice(2));
    const res = stampOrVerifyAdminWebSri(dir, { verifyOnly });
    if (!res.ok) {
      for (const err of res.errors) {
        console.error(`FATAL: ${err}`);
      }
      process.exit(1);
    }
    const mode = verifyOnly ? "verify-only" : res.stamped ? "stamped" : "up-to-date";
    console.log(`PASS [Admin Web SHA-384 SRI (${mode})]: verified ${res.assets.length} local asset(s) in ${dir}`);
    for (const a of res.assets) {
      console.log(`  - [${a.kind}] ${a.path}: ${a.integrity}`);
    }
    process.exit(0);
  } catch (err) {
    console.error(`FATAL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
