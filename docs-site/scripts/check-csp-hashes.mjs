#!/usr/bin/env node
// Verifies that every inline <script> and <style> SHA-256 hash in docs-site/dist/
// is pinned inside infra/kijiji-platform/Caddyfile.platform for docs.getkijiji.com.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DOCS_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(DOCS_ROOT, '..');
const DIST_DIR = path.join(DOCS_ROOT, 'dist');
const DEFAULT_CADDYFILE = path.join(REPO_ROOT, 'infra', 'kijiji-platform', 'Caddyfile.platform');

function resolveCaddyfilePath() {
  const idx = process.argv.indexOf('--caddyfile');
  if (idx !== -1 && process.argv[idx + 1]) {
    return path.resolve(process.argv[idx + 1]);
  }
  return DEFAULT_CADDYFILE;
}

function walkHtml(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkHtml(full, out);
    else if (entry.name.endsWith('.html')) out.push(full);
  }
  return out.sort();
}

function main() {
  if (!fs.existsSync(DIST_DIR)) {
    console.error('docs-site/dist/ not found. Run npm run build first.');
    process.exit(1);
  }

  const scriptHashes = new Set();
  const styleHashes = new Set();

  for (const file of walkHtml(DIST_DIR)) {
    const html = fs.readFileSync(file, 'utf8');
    for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      if (!/\bsrc\s*=/i.test(m[1]) && m[2].length > 0) {
        scriptHashes.add(`'sha256-${crypto.createHash('sha256').update(m[2], 'utf8').digest('base64')}'`);
      }
    }
    for (const m of html.matchAll(/<style\b([^>]*)>([\s\S]*?)<\/style>/gi)) {
      if (m[2].length > 0) {
        styleHashes.add(`'sha256-${crypto.createHash('sha256').update(m[2], 'utf8').digest('base64')}'`);
      }
    }
  }

  const sortedScripts = [...scriptHashes].sort();
  const sortedStyles = [...styleHashes].sort();

  const expectedCsp = [
    "default-src 'self'",
    `script-src 'self' 'wasm-unsafe-eval' ${sortedScripts.join(' ')}`.trim(),
    "worker-src 'self'",
    `style-src 'self' ${sortedStyles.join(' ')}`.trim(),
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');

  if (process.argv.includes('--print-csp')) {
    console.log(expectedCsp);
    return;
  }

  const caddyfile = resolveCaddyfilePath();
  if (!fs.existsSync(caddyfile)) {
    console.error(`Missing ${caddyfile}`);
    process.exit(1);
  }

  const caddyText = fs.readFileSync(caddyfile, 'utf8');
  const docsBlockIdx = caddyText.indexOf('https://docs.');
  const docsBlock = docsBlockIdx !== -1 ? caddyText.slice(docsBlockIdx) : caddyText;

  const missing = [...sortedScripts, ...sortedStyles].filter((h) => !docsBlock.includes(h));
  if (missing.length > 0) {
    console.error(`Docs CSP hash check FAILED (${missing.length} unpinned hash(es) in Caddyfile.platform):`);
    for (const h of missing) console.error(`  - ${h}`);
    console.error('\nUpdated CSP header for docs.getkijiji.com:\n' + expectedCsp);
    process.exit(1);
  }

  console.log(
    `Docs CSP hash check PASSED (${sortedScripts.length} script + ${sortedStyles.length} style hashes pinned in infra/kijiji-platform/Caddyfile.platform).`
  );
}

main();
