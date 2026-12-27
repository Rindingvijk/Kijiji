#!/usr/bin/env node
// ADR-0006 §4.6 Fail-Closed Anti-Poisoning CI Lint for Kijiji Documentation Portal.
//
// Scans docs-site/content and/or generated dist/llms*.txt + dist/*.md and fails
// non-zero if any unsafe pattern appears:
//  - Mutable `:latest` container tags
//  - Disabled fail-closed server flags (`REQUIRE_RELAY_MEMBERSHIP=false`, `NIP42_ENFORCE_*=false`)
//  - Wildcard CORS headers (`Access-Control-Allow-Origin: *`)
//  - Raw `<script` tags in Markdown
//  - Real private keys / tokens / secrets (must use `<REDACTED_SECRET>`)
//  - Local developer host paths (`C:\Users\`, `B:\Vibecode_Projects\`, `/Users/`, `/home/<user>`)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CONTENT_DIR = path.join(ROOT, 'content');
const DIST_DIR = path.join(ROOT, 'dist');

const RULES = [
  {
    id: 'NO_LATEST_TAG',
    regex: /(?<![A-Za-z0-9_]):latest\b/g,
    message: 'Mutable `:latest` container image tag is forbidden; pin `@sha256:` digests.',
  },
  {
    id: 'NO_DISABLED_MEMBERSHIP',
    regex: /REQUIRE_RELAY_MEMBERSHIP\s*=\s*false/gi,
    message: 'Disabling `REQUIRE_RELAY_MEMBERSHIP` in documentation is forbidden.',
  },
  {
    id: 'NO_DISABLED_NIP42',
    regex: /NIP42_ENFORCE_[A-Z0-9_]*\s*=\s*false/gi,
    message: 'Disabling `NIP42_ENFORCE_*` flags in documentation is forbidden.',
  },
  {
    id: 'NO_WILDCARD_CORS',
    regex: /Access-Control-Allow-Origin\s*:\s*\*/gi,
    message: 'Wildcard CORS header (`Access-Control-Allow-Origin: *`) is forbidden.',
  },
  {
    id: 'NO_RAW_SCRIPT_TAG',
    regex: /<script\b/gi,
    message: 'Raw `<script>` tags are forbidden in Markdown documentation.',
  },
  {
    id: 'NO_REAL_NSEC',
    regex: /\bnsec1[02-9ac-hj-np-z]{25,}\b/g,
    message: 'Potential real Nostr private key (`nsec1...`) detected; use `<REDACTED_SECRET>`.',
  },
  {
    id: 'NO_PRIVATE_KEY_PEM',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
    message: 'Private key PEM material detected; use `<REDACTED_SECRET>`.',
  },
  {
    id: 'NO_LOCAL_HOST_PATH',
    regex: /(?:[A-Z]:\\(?:Users|Vibecode_Projects)\\|\/Users\/[A-Za-z0-9._-]+\/|\/home\/[A-Za-z0-9._-]+\/)/g,
    message: 'Local developer filesystem path detected; use repo-relative paths instead.',
  },
];

function collectFiles(dir, predicate) {
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(full, predicate));
    } else if (predicate(full)) {
      results.push(full);
    }
  }
  return results.sort();
}

function scanFiles(files) {
  const violations = [];
  for (const file of files) {
    const text = fs.readFileSync(file, 'utf-8');
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      for (const rule of RULES) {
        rule.regex.lastIndex = 0;
        if (rule.regex.test(lines[i])) {
          violations.push({
            file: path.relative(ROOT, file).replace(/\\/g, '/'),
            line: i + 1,
            rule: rule.id,
            message: rule.message,
          });
        }
      }
    }
  }
  return violations;
}

function main() {
  const args = new Set(process.argv.slice(2));
  const checkSource = args.has('--source-only') || (!args.has('--dist-only'));
  const checkDist = args.has('--dist-only') || (!args.has('--source-only'));

  const targets = [];
  if (checkSource) {
    targets.push(...collectFiles(CONTENT_DIR, (f) => /\.(md|mdx)$/i.test(f)));
  }
  if (checkDist) {
    targets.push(
      ...collectFiles(
        DIST_DIR,
        (f) => /\.md$/i.test(f) || /llms(?:-full)?\.txt$/i.test(path.basename(f))
      )
    );
  }

  const violations = scanFiles(targets);
  if (violations.length > 0) {
    console.error(`ADR-0006 Anti-Poisoning Docs Lint FAILED (${violations.length} violation(s)):`);
    for (const v of violations) {
      console.error(`  [${v.rule}] ${v.file}:${v.line} — ${v.message}`);
    }
    process.exit(1);
  }

  console.log(`ADR-0006 Anti-Poisoning Docs Lint PASSED (${targets.length} file(s) verified).`);
}

main();
