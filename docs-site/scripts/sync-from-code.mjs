#!/usr/bin/env node
// ADR-0006 Single-Source-of-Truth Documentation Sync & CI Drift Gate.
//
// Parses canonical Rust sources & SQL migrations directly from Project_Communty_App:
//   1. crates/core-types/src/error.rs           -> ErrorCode wire taxonomy & count
//   2. crates/core-redaction/src/lib.rs         -> Pillar R3.3 RedactionClass variants
//   3. services/relay-server/src/**/*.rs        -> Live server FF_* feature flags
//   4. crates/app-runtime/src/ffi_cabi.rs       -> Production vs test-harness C-ABI FFI exports
//   5. migrations/relay_{sqlite,postgres}/*.sql -> Dual-engine forward migration parity & inventory
//
// Usage:
//   node docs-site/scripts/sync-from-code.mjs          # Update auto-sync sections in MDX & verify
//   node docs-site/scripts/sync-from-code.mjs --check  # Read-only CI drift gate (fails non-zero on drift)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DOCS_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(DOCS_ROOT, '..');
const CONTENT_DOCS = path.join(DOCS_ROOT, 'content', 'docs');

const CHECK_ONLY = process.argv.includes('--check');

function readUtf8(relPath) {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8').replace(/\r\n/g, '\n');
}

function walkFiles(dir, predicate, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name, 'en'))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, predicate, out);
    else if (predicate(full)) out.push(full);
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. Parse crates/core-types/src/error.rs
// ---------------------------------------------------------------------------
function extractErrorCodes() {
  const src = readUtf8('crates/core-types/src/error.rs');
  const enumMatch = src.match(/pub enum ErrorCode\s*\{([\s\S]*?)\n\}/);
  if (!enumMatch) throw new Error('Could not parse pub enum ErrorCode in crates/core-types/src/error.rs');

  const wireMap = new Map();
  for (const m of src.matchAll(/Self::([A-Za-z0-9_]+)\s*=>\s*"([A-Z0-9_]+)"/g)) {
    wireMap.set(m[1], m[2]);
  }

  const groups = [];
  let currentGroup = { heading: 'General', codes: [] };

  for (const rawLine of enumMatch[1].split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('//') && !line.startsWith('///')) {
      const label = line.replace(/^\/\/\s*/, '').trim();
      if (currentGroup.codes.length > 0) groups.push(currentGroup);
      currentGroup = { heading: label, codes: [] };
      continue;
    }
    if (line.startsWith('///') || line.startsWith('#[')) continue;
    const varMatch = line.match(/^([A-Z][A-Za-z0-9_]+),?$/);
    if (varMatch) {
      const variant = varMatch[1];
      const wire = wireMap.get(variant);
      if (!wire) {
        throw new Error(`ErrorCode variant ${variant} missing from as_str() match in error.rs`);
      }
      currentGroup.codes.push({ variant, wire });
    }
  }
  if (currentGroup.codes.length > 0) groups.push(currentGroup);

  const total = groups.reduce((acc, g) => acc + g.codes.length, 0);
  if (total !== wireMap.size) {
    throw new Error(`ErrorCode mismatch: parsed ${total} enum variants vs ${wireMap.size} as_str() arms`);
  }

  return { total, groups };
}

function renderErrorCodesMarkdown({ total, groups }) {
  const lines = [
    `Every failure crossing a bounded-context seam returns a sanitized \`DomainError { code, module_boundary, trace_id, safe_detail }\` (\`crates/core-types/src/error.rs\`) containing one of **${total} stable \`SCREAMING_SNAKE_CASE\` codes** and zero raw PII, secrets, or stack traces.`,
    '',
    `## Canonical \`ErrorCode\` Taxonomy (${total} Codes)`,
    '',
    '| Domain | Canonical Wire Codes |',
    '| :--- | :--- |',
  ];
  for (const g of groups) {
    const codeList = g.codes.map((c) => `\`${c.wire}\``).join(', ');
    lines.push(`| **${g.heading} (${g.codes.length})** | ${codeList} |`);
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// 2. Parse crates/core-redaction/src/lib.rs
// ---------------------------------------------------------------------------
function extractRedactionClasses() {
  const src = readUtf8('crates/core-redaction/src/lib.rs');
  const enumMatch = src.match(/pub enum RedactionClass\s*\{([\s\S]*?)\n\}/);
  if (!enumMatch) throw new Error('Could not parse pub enum RedactionClass in crates/core-redaction/src/lib.rs');
  const variants = [];
  for (const m of enumMatch[1].matchAll(/^\s*([A-Z][A-Za-z0-9_]+)\s*=\s*(\d+),/gm)) {
    variants.push({ name: m[1], id: Number(m[2]) });
  }
  return variants.sort((a, b) => a.id - b.id);
}

// ---------------------------------------------------------------------------
// 3. Parse live server FF_* flags in services/relay-server/src
// ---------------------------------------------------------------------------
function extractLiveServerFeatureFlags() {
  const files = walkFiles(path.join(REPO_ROOT, 'services', 'relay-server', 'src'), (f) => f.endsWith('.rs'));
  const flags = new Set();
  for (const f of files) {
    const src = fs.readFileSync(f, 'utf8');
    for (const m of src.matchAll(/\b(FF_[A-Z0-9_]+)\b/g)) {
      const name = m[1];
      if (name.endsWith('_') || name.includes('CANARY')) continue;
      flags.add(name);
    }
  }
  return [...flags].sort((a, b) => a.localeCompare(b, 'en'));
}

// ---------------------------------------------------------------------------
// 4. Parse C-ABI FFI exports in crates/app-runtime/src/ffi_cabi.rs
// ---------------------------------------------------------------------------
function extractFfiExports() {
  const src = readUtf8('crates/app-runtime/src/ffi_cabi.rs');
  const lines = src.split('\n');
  const prod = [];
  const testOnly = [];

  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([a-z0-9_]+)/);
    if (!m) continue;
    const fnName = m[1];
    // Look up to 6 lines above for #[cfg(feature = "test-ffi-harness")]
    const headerWindow = lines.slice(Math.max(0, i - 6), i).join('\n');
    if (/cfg\s*\(\s*feature\s*=\s*"test-ffi-harness"\s*\)/.test(headerWindow)) {
      testOnly.push(fnName);
    } else {
      prod.push(fnName);
    }
  }
  return { prod, testOnly };
}

// ---------------------------------------------------------------------------
// 5. Parse forward SQL migrations in migrations/relay_{sqlite,postgres}
// ---------------------------------------------------------------------------
function extractMigrations() {
  const sqliteDir = path.join(REPO_ROOT, 'migrations', 'relay_sqlite');
  const pgDir = path.join(REPO_ROOT, 'migrations', 'relay_postgres');
  const listUp = (dir) =>
    fs
      .readdirSync(dir)
      .filter((f) => f.endsWith('.sql') && !f.endsWith('.down.sql'))
      .sort((a, b) => a.localeCompare(b, 'en'));

  const sqlite = listUp(sqliteDir);
  const pg = listUp(pgDir);
  return { sqlite, pg };
}

// ---------------------------------------------------------------------------
// Marker block updater / checker
// ---------------------------------------------------------------------------
function syncMarkerBlock(relMdxPath, markerId, renderedBody, driftErrors, updatedFiles) {
  const absPath = path.join(CONTENT_DOCS, relMdxPath);
  const current = fs.readFileSync(absPath, 'utf8').replace(/\r\n/g, '\n');
  const startTag = `{/* AUTO-SYNC:START ${markerId} */}`;
  const endTag = `{/* AUTO-SYNC:END ${markerId} */}`;

  const startIdx = current.indexOf(startTag);
  const endIdx = current.indexOf(endTag);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    driftErrors.push(`Missing AUTO-SYNC markers "${markerId}" in docs-site/content/docs/${relMdxPath}`);
    return;
  }

  const next =
    current.slice(0, startIdx + startTag.length) +
    '\n' +
    renderedBody.trim() +
    '\n' +
    current.slice(endIdx);

  if (next !== current) {
    if (CHECK_ONLY) {
      driftErrors.push(
        `Docs drift in docs-site/content/docs/${relMdxPath} (block "${markerId}" out of sync with Rust source; run "just docs-update")`
      );
    } else {
      fs.writeFileSync(absPath, next, 'utf8');
      updatedFiles.push(`docs-site/content/docs/${relMdxPath}`);
    }
  }
}

function main() {
  const driftErrors = [];
  const updatedFiles = [];

  // 1. ErrorCode taxonomy auto-sync
  const errorCodes = extractErrorCodes();
  syncMarkerBlock(
    'reference/error-codes-and-redaction.mdx',
    'error-codes',
    renderErrorCodesMarkdown(errorCodes),
    driftErrors,
    updatedFiles
  );

  // 2. RedactionClass drift assertion
  const redactionClasses = extractRedactionClasses();
  const errDoc = fs.readFileSync(path.join(CONTENT_DOCS, 'reference/error-codes-and-redaction.mdx'), 'utf8');
  for (const rc of redactionClasses) {
    if (!errDoc.includes(`\`${rc.name}\``)) {
      driftErrors.push(
        `RedactionClass::${rc.name} (#${rc.id}) missing from docs-site/content/docs/reference/error-codes-and-redaction.mdx`
      );
    }
  }

  // 3. Live server FF_* flags auto-sync summary + coverage assertion
  const liveFlags = extractLiveServerFeatureFlags();
  const ffDocPath = path.join(CONTENT_DOCS, 'reference/feature-flags-and-env.mdx');
  const ffSummary = `Verified directly from \`services/relay-server/src/\`: **${liveFlags.length} live server \`FF_*\` flags** (${liveFlags.map((f) => `\`${f}\``).join(', ')}).`;
  syncMarkerBlock('reference/feature-flags-and-env.mdx', 'live-ff-summary', ffSummary, driftErrors, updatedFiles);
  const ffDoc = fs.readFileSync(ffDocPath, 'utf8');
  for (const flag of liveFlags) {
    // Check that the flag appears in the main documentation table outside the summary line too
    const matches = ffDoc.match(new RegExp(`\\| \`${flag}\` \\|`, 'g'));
    if (!matches || matches.length === 0) {
      driftErrors.push(
        `Live server flag \`${flag}\` is missing its table row in docs-site/content/docs/reference/feature-flags-and-env.mdx`
      );
    }
  }

  // 4. C-ABI FFI exports auto-sync summary + exact count/coverage assertion
  const ffi = extractFfiExports();
  const ffiDocPath = path.join(CONTENT_DOCS, 'developers/workspace-and-ffi.mdx');
  const ffiSummary = `Verified directly from \`crates/app-runtime/src/ffi_cabi.rs\`: **${ffi.prod.length} production C-ABI exports** and **${ffi.testOnly.length} \`test-ffi-harness\`-only exports**.`;
  syncMarkerBlock('developers/workspace-and-ffi.mdx', 'ffi-exports-summary', ffiSummary, driftErrors, updatedFiles);
  const ffiDoc = fs.readFileSync(ffiDocPath, 'utf8');
  for (const fnName of [...ffi.prod, ...ffi.testOnly]) {
    if (!ffiDoc.includes(`\`${fnName}\``)) {
      driftErrors.push(
        `C-ABI export \`${fnName}\` missing from docs-site/content/docs/developers/workspace-and-ffi.mdx`
      );
    }
  }

  // 5. SQL migration parity & inventory assertion
  const { sqlite, pg } = extractMigrations();
  if (JSON.stringify(sqlite) !== JSON.stringify(pg)) {
    driftErrors.push(
      `SQLite vs PostgreSQL forward migration mismatch: sqlite=[${sqlite.join(', ')}] vs postgres=[${pg.join(', ')}]`
    );
  }
  const backupDoc = fs.readFileSync(path.join(CONTENT_DOCS, 'self-hosting/backups-and-storage.mdx'), 'utf8');
  for (const mig of sqlite) {
    if (!backupDoc.includes(`\`${mig}\``)) {
      driftErrors.push(
        `Forward migration \`${mig}\` missing from docs-site/content/docs/self-hosting/backups-and-storage.mdx`
      );
    }
  }

  if (driftErrors.length > 0) {
    console.error(`Docs Code-Sync Drift Check FAILED (${driftErrors.length} issue(s)):`);
    for (const err of driftErrors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  if (updatedFiles.length > 0) {
    console.log(`Updated ${updatedFiles.length} file(s): ${[...new Set(updatedFiles)].join(', ')}`);
  }
  console.log(
    `Docs Code-Sync PASSED (${errorCodes.total} ErrorCodes, ${redactionClasses.length} RedactionClasses, ${liveFlags.length} live FF_* flags, ${ffi.prod.length}+${ffi.testOnly.length} FFI exports, ${sqlite.length} paired SQL migrations).`
  );
}

main();
