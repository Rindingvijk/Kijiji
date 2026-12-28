#!/usr/bin/env node
/**
 * Project_Communty_App — SEC-P3-05 / SEC-FC-08 Bitcoin-Only `breez-sdk-spark` CI Gate
 * Governed by ADR-0003 §4.1 #2 Rev-2 (2026-12-27, Option B-1) & ADR-0006 §18 / ARCH-P5S3-001 §7.1.
 *
 * Enforces all 4 hard gates (zero external npm dependencies, cross-platform Node ESM):
 *   Gate 1 — Workspace Boundary Isolation (0 Spark crates under default features or outside adapter-wallet-spark/src/live_spark.rs)
 *   Gate 2 — Forbidden Optional Features & Crates (0 boltz/passkey/turnkey/postgres/mysql/uniffi/db-storage-api/test-utils/browser-tests,
 *            0 boltz-client/openssl-sys/aws-lc-rs/aws-lc-sys/aws_lc_rs/lopdf, reqwest strictly inside platform-utils / breez-sdk-common)
 *   Gate 3 — Static Zero-Token / Zero-Stablecoin / Zero-Fiat-Onramp Source Audit + ALL 6 unconditional Config locks
 *            + mandatory validated `config.lnurl_domain = validate_optional_spark_lnurl_domain(...)` (0 raw `Some(...)`, 0 `breez.tips`)
 *   Gate 4 — Zero Network::Mainnet / LiveSparkNetwork::Mainnet / live-spark-mainnet leak across BOTH
 *            `crates/adapter-wallet-spark` AND `crates/app-runtime` outside `live-spark-mainnet` feature guards
 */

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const FORBIDDEN_DEFAULT_SPARK_CRATES = new Set([
  "breez-sdk-spark",
  "breez-sdk-common",
  "spark",
  "spark-wallet",
  "spark-sqlite",
  "flashnet",
  "boltz-client",
]);

const FORBIDDEN_BREEZ_FEATURES = [
  "boltz",
  "passkey",
  "turnkey",
  "turnkey-p256",
  "postgres",
  "mysql",
  "uniffi",
  "db-storage-api",
  "test-utils",
  "browser-tests",
];

const FORBIDDEN_GLOBAL_CRATES_OR_FEATURES_RE =
  /\b(boltz-client|openssl-sys|aws-lc-rs|aws-lc-sys|aws_lc_rs|lopdf)\b/i;

const UNCONDITIONALLY_BANNED_SOURCE_APIS = [
  "StableBalanceConfig",
  "CrossChainConfig",
  "buy_bitcoin",
  "MoonpayProvider",
  "get_token_issuer",
  "mint_token",
  "burn_token",
  "new_bridging_client",
  "BridgingClient",
  "TokenConversion",
  "TokenConversionMiddleware",
  "FlashnetTokenConverter",
  "PrepareSendBatchRequest",
  "SendBatchRequest",
  "ReceivePaymentMethod::CrossChain",
  "PaymentRequest::CrossChain",
];

const PROD_ONLY_BANNED_SOURCE_PATTERNS = [
  { label: "PaymentMethod::Token", re: /\bPaymentMethod::Token\b/ },
  { label: "PaymentDetails::Token", re: /\bPaymentDetails::Token\b/ },
  { label: "SendPaymentMethod::CrossChainAddress", re: /\bSendPaymentMethod::CrossChainAddress\b/ },
  { label: "ConversionOptions", re: /\bConversionOptions\b/ },
  { label: "ConversionType::FromBitcoin", re: /\bConversionType::FromBitcoin\b/ },
  { label: "ConversionType::ToBitcoin", re: /\bConversionType::ToBitcoin\b/ },
  // Negative checks preventing silent re-enabling of any locked Config field, raw lnurl_domain, breez.tips, or token/conversion sends in prod.
  { label: "lnurl_domain = Some(...)", re: /\blnurl_domain\s*=\s*Some\b/ },
  { label: "lnurl_domain -> breez.tips", re: /\blnurl_domain\s*[:=][^\n;]*breez\.tips/i },
  { label: "stable_balance_config = Some(...)", re: /\bstable_balance_config\s*=\s*Some\b/ },
  { label: "cross_chain_config = Some(...)", re: /\bcross_chain_config\s*=\s*Some\b/ },
  { label: "real_time_sync_server_url = Some(...)", re: /\breal_time_sync_server_url\s*=\s*Some\b/ },
  {
    label: "use_default_external_input_parsers = true",
    re: /\buse_default_external_input_parsers\s*=\s*true\b/,
  },
  { label: "external_input_parsers = Some(...)", re: /\bexternal_input_parsers\s*=\s*Some\b/ },
  {
    label: "token_optimization_config.auto_enabled = true",
    re: /\btoken_optimization_config\.auto_enabled\s*=\s*true\b/,
  },
  { label: "token_identifier: Some(...)", re: /\btoken_identifier\s*:\s*Some\b/ },
  { label: "conversion_options: Some(...)", re: /\bconversion_options\s*:\s*Some\b/ },
];

const REQUIRED_CONFIG_LOCKS = [
  {
    label: "config.lnurl_domain = validate_optional_spark_lnurl_domain(...)",
    re: /\bconfig\.lnurl_domain\s*=\s*validate_optional_spark_lnurl_domain\s*\(/,
  },
  { label: "stable_balance_config = None", re: /\bstable_balance_config\s*=\s*None\s*;/ },
  { label: "cross_chain_config = None", re: /\bcross_chain_config\s*=\s*None\s*;/ },
  {
    label: "token_optimization_config.auto_enabled = false",
    re: /\btoken_optimization_config\.auto_enabled\s*=\s*false\s*;/,
  },
  {
    label: "use_default_external_input_parsers = false",
    re: /\buse_default_external_input_parsers\s*=\s*false\s*;/,
  },
  { label: "external_input_parsers = None", re: /\bexternal_input_parsers\s*=\s*None\s*;/ },
  {
    label: "real_time_sync_server_url = None",
    re: /\breal_time_sync_server_url\s*=\s*None\s*;/,
  },
];

/**
 * Masks the body of `pub fn validate_spark_lnurl_domain(...) { ... }` (the single canonical
 * denylist validator) so Gate 3 can unconditionally ban literal `breez.tips` anywhere else in prod.
 */
function maskValidateSparkLnurlDomainFn(prodCode) {
  const masked = maskRustStringAndCharLiterals(prodCode);
  const fnRe = /\bpub\s+fn\s+validate_spark_lnurl_domain\b/g;
  const match = fnRe.exec(masked);
  if (!match) return prodCode;
  let i = match.index + match[0].length;
  while (i < masked.length && masked[i] !== "{") i += 1;
  if (i >= masked.length) return prodCode;
  const bodyStart = i;
  let depth = 0;
  while (i < masked.length) {
    if (masked[i] === "{") depth += 1;
    else if (masked[i] === "}") {
      depth -= 1;
      if (depth === 0) {
        const bodyEnd = i + 1;
        return (
          prodCode.slice(0, bodyStart) +
          prodCode.slice(bodyStart, bodyEnd).replace(/[^\n]/g, " ") +
          prodCode.slice(bodyEnd)
        );
      }
    }
    i += 1;
  }
  return prodCode;
}

function isIdentChar(ch) {
  return ch !== "" && /[A-Za-z0-9_]/.test(ch);
}

/**
 * Checks whether `src` starts a Rust raw string literal (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
 * at index `i`. Returns `{ prefixLen, hashCount }` if matched, otherwise `null`.
 */
function matchRustRawStringStart(src, i) {
  const prev = i > 0 ? src[i - 1] : "";
  if (isIdentChar(prev)) return null;

  let j = i;
  if ((src[j] === "b" || src[j] === "c") && src[j + 1] === "r") {
    j += 2;
  } else if (src[j] === "r") {
    j += 1;
  } else {
    return null;
  }

  let hashCount = 0;
  while (j < src.length && src[j] === "#") {
    hashCount += 1;
    j += 1;
  }
  if (src[j] !== '"') return null;

  return { prefixLen: j - i + 1, hashCount };
}

/** Strip Rust line and block comments while respecting normal & raw string literals and preserving newlines. */
export function stripRustComments(src) {
  let out = "";
  let i = 0;
  let blockDepth = 0;
  let inString = false;
  let inChar = false;
  let rawHashCount = -1;

  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1] ?? "";

    if (blockDepth > 0) {
      if (ch === "/" && next === "*") {
        blockDepth += 1;
        out += "  ";
        i += 2;
        continue;
      }
      if (ch === "*" && next === "/") {
        blockDepth -= 1;
        out += "  ";
        i += 2;
        continue;
      }
      out += ch === "\n" ? "\n" : " ";
      i += 1;
      continue;
    }

    if (rawHashCount >= 0) {
      out += ch;
      if (ch === '"') {
        let matched = 0;
        while (matched < rawHashCount && src[i + 1 + matched] === "#") {
          matched += 1;
        }
        if (matched === rawHashCount) {
          if (matched > 0) {
            out += src.slice(i + 1, i + 1 + matched);
          }
          i += 1 + matched;
          rawHashCount = -1;
          continue;
        }
      }
      i += 1;
      continue;
    }

    if (inString) {
      out += ch;
      if (ch === "\\" && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }

    if (inChar) {
      out += ch;
      if (ch === "\\" && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") inChar = false;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      while (i < src.length && src[i] !== "\n") {
        out += " ";
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      blockDepth = 1;
      out += "  ";
      i += 2;
      continue;
    }

    const rawStart = matchRustRawStringStart(src, i);
    if (rawStart) {
      out += src.slice(i, i + rawStart.prefixLen);
      i += rawStart.prefixLen;
      rawHashCount = rawStart.hashCount;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    // Avoid treating Rust lifetime tokens (`'a`, `'static`) as char literals.
    if (ch === "'" && (next === "\\" || src[i + 2] === "'")) {
      inChar = true;
      out += ch;
      i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Replaces the interior of Rust string, raw string, and char literals with spaces (preserving
 * exact string length & newlines) so brace/semicolon/token scanners never desynchronize on literals.
 */
function maskRustStringAndCharLiterals(codeNoComments) {
  let out = "";
  let i = 0;
  let inString = false;
  let inChar = false;
  let rawHashCount = -1;

  while (i < codeNoComments.length) {
    const ch = codeNoComments[i];
    const next = codeNoComments[i + 1] ?? "";

    if (rawHashCount >= 0) {
      if (ch === '"') {
        let matched = 0;
        while (matched < rawHashCount && codeNoComments[i + 1 + matched] === "#") {
          matched += 1;
        }
        if (matched === rawHashCount) {
          out += '"' + "#".repeat(matched);
          i += 1 + matched;
          rawHashCount = -1;
          continue;
        }
      }
      out += ch === "\n" ? "\n" : " ";
      i += 1;
      continue;
    }

    if (inString) {
      if (ch === "\\" && i + 1 < codeNoComments.length) {
        out += " ";
        out += codeNoComments[i + 1] === "\n" ? "\n" : " ";
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
        out += '"';
      } else {
        out += ch === "\n" ? "\n" : " ";
      }
      i += 1;
      continue;
    }

    if (inChar) {
      if (ch === "\\" && i + 1 < codeNoComments.length) {
        out += "  ";
        i += 2;
        continue;
      }
      if (ch === "'") {
        inChar = false;
        out += "'";
      } else {
        out += ch === "\n" ? "\n" : " ";
      }
      i += 1;
      continue;
    }

    const rawStart = matchRustRawStringStart(codeNoComments, i);
    if (rawStart) {
      out += codeNoComments.slice(i, i + rawStart.prefixLen);
      i += rawStart.prefixLen;
      rawHashCount = rawStart.hashCount;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += '"';
      i += 1;
      continue;
    }

    if (ch === "'" && (next === "\\" || codeNoComments[i + 2] === "'")) {
      inChar = true;
      out += "'";
      i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Item-aware splitter removing ONLY `#[cfg(test)]` and `#[cfg(all(..., test, ...))]` attributed
 * Rust items (`fn`, `mod`, `struct`, `impl`, `use`, `const`, etc.) via balanced brace/statement
 * scanning. Preserves all subsequent production code and preserves newlines so line numbers stay exact.
 */
export function splitRustProdAndTests(codeNoComments) {
  const masked = maskRustStringAndCharLiterals(codeNoComments);
  const testAttrRe = /#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]/g;
  const removedRanges = [];

  let cursor = 0;
  while (cursor < codeNoComments.length) {
    testAttrRe.lastIndex = cursor;
    const match = testAttrRe.exec(codeNoComments);
    if (!match) break;

    const attrStart = match.index;
    // Ignore matches inside string or raw string literals.
    if (masked[attrStart] !== "#") {
      cursor = match.index + 1;
      continue;
    }

    let i = match.index + match[0].length;
    // Skip whitespace and any stacked attributes (e.g. `#[allow(...)]`, `#[tokio::test]`, `#[cfg(...)]`).
    while (i < masked.length) {
      while (i < masked.length && /\s/.test(masked[i])) i += 1;
      if (masked[i] === "#" && masked[i + 1] === "[") {
        let bDepth = 0;
        i += 1; // at '['
        while (i < masked.length) {
          if (masked[i] === "[") bDepth += 1;
          else if (masked[i] === "]") {
            bDepth -= 1;
            if (bDepth === 0) {
              i += 1;
              break;
            }
          }
          i += 1;
        }
        continue;
      }
      break;
    }

    // Scan the attached item to its balanced closing `}` or top-level `;`.
    let braceDepth = 0;
    let parenDepth = 0;
    let bracketDepth = 0;
    let sawBrace = false;
    let itemEnd = masked.length;

    while (i < masked.length) {
      const ch = masked[i];
      if (ch === "(") {
        parenDepth += 1;
      } else if (ch === ")") {
        parenDepth = Math.max(0, parenDepth - 1);
      } else if (ch === "[") {
        bracketDepth += 1;
      } else if (ch === "]") {
        bracketDepth = Math.max(0, bracketDepth - 1);
      } else if (ch === "{") {
        braceDepth += 1;
        sawBrace = true;
      } else if (ch === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
        if (sawBrace && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
          itemEnd = i + 1;
          // Consume trailing `;` for braced statements such as `use foo::{a, b};` or `const X = S {};`.
          let lookahead = itemEnd;
          while (lookahead < masked.length && /\s/.test(masked[lookahead])) lookahead += 1;
          if (masked[lookahead] === ";") {
            itemEnd = lookahead + 1;
          }
          break;
        }
      } else if (ch === ";" && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
        itemEnd = i + 1;
        break;
      }
      i += 1;
    }

    removedRanges.push([attrStart, itemEnd]);
    cursor = itemEnd;
  }

  if (removedRanges.length === 0) {
    return { prod: codeNoComments, tests: "" };
  }

  let prod = "";
  const testChunks = [];
  let prev = 0;
  for (const [start, end] of removedRanges) {
    prod += codeNoComments.slice(prev, start);
    const removed = codeNoComments.slice(start, end);
    prod += removed.replace(/[^\n]/g, " ");
    testChunks.push(removed);
    prev = end;
  }
  prod += codeNoComments.slice(prev);

  return { prod, tests: testChunks.join("\n") };
}

/** Extracts exact crate names from `cargo tree` lines (`<tree-prefix><crate-name> v<version>`). */
export function extractCargoTreeCrateNames(cargoTreeOutput) {
  const names = new Set();
  for (const rawLine of cargoTreeOutput.split(/\r?\n/)) {
    const m = rawLine.match(/^([│├└─\s]*)([A-Za-z0-9_-]+)\s+v\d/);
    if (m) {
      names.add(m[2]);
    }
  }
  return names;
}

/** Gate 1: Workspace boundary isolation & single-module `breez_sdk_spark` containment. */
export function checkWorkspaceBoundaryIsolation({
  defaultWorkspaceTree,
  nonWalletCrateTrees,
  liveSparkFeatureTree,
  otherWorkspaceRsFiles,
}) {
  const errors = [];

  for (const crateName of extractCargoTreeCrateNames(defaultWorkspaceTree)) {
    if (FORBIDDEN_DEFAULT_SPARK_CRATES.has(crateName)) {
      errors.push(`Gate 1 FAIL: Spark crate '${crateName}' leaked into default workspace dependency tree`);
    }
  }

  for (const [pkg, tree] of Object.entries(nonWalletCrateTrees)) {
    for (const crateName of extractCargoTreeCrateNames(tree)) {
      if (FORBIDDEN_DEFAULT_SPARK_CRATES.has(crateName)) {
        errors.push(`Gate 1 FAIL: Spark crate '${crateName}' leaked into non-wallet crate '${pkg}'`);
      }
    }
  }

  if (!/\bbreez-sdk-spark\b/.test(liveSparkFeatureTree)) {
    errors.push("Gate 1 FAIL: breez-sdk-spark missing under --features live-spark-sdk (stubbed feature?)");
  }

  for (const { relPath, content } of otherWorkspaceRsFiles) {
    const stripped = stripRustComments(content);
    if (/\bbreez_sdk_spark\b/.test(stripped)) {
      errors.push(
        `Gate 1 FAIL: breez_sdk_spark referenced outside crates/adapter-wallet-spark/src/live_spark.rs (${relPath})`
      );
    }
  }

  return { ok: errors.length === 0, errors };
}

const ALLOWED_REQWEST_PARENTS = new Set(["platform-utils", "breez-sdk-common"]);

/** Parse indentation-based `cargo tree` output and assert every `reqwest` parent is strictly inside breez-sdk-spark internals. */
export function findUnauthorizedReqwestParents(cargoTreeOutput) {
  const badParents = [];
  const stack = []; // Array<{ depth: number, name: string }>

  for (const rawLine of cargoTreeOutput.split(/\r?\n/)) {
    const m = rawLine.match(/^([│├└─\s]*)([A-Za-z0-9_-]+)\s+v\d/);
    if (!m) continue;
    const prefix = m[1];
    const crateName = m[2];
    const depth = prefix.length;

    while (stack.length > 0 && stack[stack.length - 1].depth >= depth) {
      stack.pop();
    }

    if (crateName === "reqwest") {
      const parent = stack.length > 0 ? stack[stack.length - 1].name : "<root>";
      if (!ALLOWED_REQWEST_PARENTS.has(parent)) {
        badParents.push(parent);
      }
    }

    stack.push({ depth, name: crateName });
  }

  return badParents;
}

/** Gate 2: Forbidden optional features on `breez-sdk-spark`, banned crates, and scoped `reqwest`. */
export function checkForbiddenFeaturesAndCrates({ liveSparkFeatureTree, liveSparkCrateTree }) {
  const errors = [];

  for (const feat of FORBIDDEN_BREEZ_FEATURES) {
    const re = new RegExp(`breez-sdk-spark\\s+feature\\s+"${feat.replace(/-/g, "\\-")}"`);
    if (re.test(liveSparkFeatureTree)) {
      errors.push(`Gate 2 FAIL: forbidden breez-sdk-spark optional feature enabled: '${feat}'`);
    }
  }

  if (!/breez-sdk-spark\s+feature\s+"sqlite"/.test(liveSparkFeatureTree)) {
    errors.push('Gate 2 FAIL: required breez-sdk-spark feature "sqlite" not enabled under live-spark-sdk');
  }

  const bannedMatch = liveSparkFeatureTree.match(FORBIDDEN_GLOBAL_CRATES_OR_FEATURES_RE);
  if (bannedMatch) {
    errors.push(`Gate 2 FAIL: forbidden crate or feature '${bannedMatch[0]}' found under live-spark-sdk`);
  }

  const badReqwestParents = findUnauthorizedReqwestParents(liveSparkCrateTree);
  for (const parent of badReqwestParents) {
    errors.push(
      `Gate 2 FAIL: reqwest pulled by unauthorized crate '${parent}' (strictly allowed only inside platform-utils / breez-sdk-common)`
    );
  }

  return { ok: errors.length === 0, errors };
}

/** Gate 3: Static zero-token/stablecoin/fiat-onramp source audit + 7 mandatory Config locks + Cargo.toml manifest pin. */
export function checkStaticBitcoinOnlySourceAudit({ adapterSrcFiles, adapterCargoToml }) {
  const errors = [];

  for (const { relPath, content } of adapterSrcFiles) {
    const stripped = stripRustComments(content);
    const { prod } = splitRustProdAndTests(stripped);

    for (const api of UNCONDITIONALLY_BANNED_SOURCE_APIS) {
      const escaped = api.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const re = new RegExp(`\\b${escaped}\\b`);
      if (re.test(stripped)) {
        errors.push(`Gate 3 FAIL: forbidden non-Bitcoin/onramp API '${api}' referenced in ${relPath}`);
      }
    }

    for (const { label, re } of PROD_ONLY_BANNED_SOURCE_PATTERNS) {
      if (re.test(prod)) {
        errors.push(`Gate 3 FAIL: forbidden non-Bitcoin production API '${label}' referenced in ${relPath}`);
      }
    }

    // SEC-FC-08: Unconditionally ban literal `breez.tips` anywhere in prod outside `validate_spark_lnurl_domain`.
    const prodWithoutDenylistFn =
      relPath.endsWith("/live_spark.rs") || relPath === "live_spark.rs"
        ? maskValidateSparkLnurlDomainFn(prod)
        : prod;
    if (/breez\.tips/i.test(prodWithoutDenylistFn)) {
      errors.push(
        `Gate 3 FAIL: forbidden hosted Breez domain 'breez.tips' referenced outside validate_spark_lnurl_domain in ${relPath}`
      );
    }
  }

  const liveSparkFile = adapterSrcFiles.find((f) => f.relPath.endsWith("/live_spark.rs") || f.relPath === "live_spark.rs");
  if (!liveSparkFile) {
    errors.push("Gate 3 FAIL: missing crates/adapter-wallet-spark/src/live_spark.rs");
  } else {
    const { prod } = splitRustProdAndTests(stripRustComments(liveSparkFile.content));
    for (const { label, re } of REQUIRED_CONFIG_LOCKS) {
      if (!re.test(prod)) {
        errors.push(`Gate 3 FAIL: mandatory Config lock missing in live_spark.rs: '${label}'`);
      }
    }
  }

  // Manifest checks on crates/adapter-wallet-spark/Cargo.toml
  const depLine = adapterCargoToml
    .split(/\r?\n/)
    .find((line) => /^\s*breez-sdk-spark\s*=/.test(line));
  if (!depLine) {
    errors.push("Gate 3 FAIL: breez-sdk-spark dependency missing in crates/adapter-wallet-spark/Cargo.toml");
  } else {
    if (!/default-features\s*=\s*false/.test(depLine)) {
      errors.push("Gate 3 FAIL: breez-sdk-spark must specify default-features = false");
    }
    if (!/features\s*=\s*\[\s*"sqlite"\s*\]/.test(depLine)) {
      errors.push('Gate 3 FAIL: breez-sdk-spark must specify strictly features = ["sqlite"]');
    }
    if (!/optional\s*=\s*true/.test(depLine)) {
      errors.push("Gate 3 FAIL: breez-sdk-spark must be optional = true");
    }
    if (!/rev\s*=\s*"[0-9a-f]{40}"/.test(depLine)) {
      errors.push("Gate 3 FAIL: breez-sdk-spark must be pinned to an immutable 40-char Git commit rev SHA");
    }
  }

  return { ok: errors.length === 0, errors };
}

function checkCargoFeaturesNoMainnetLeak(crateLabel, cargoToml, errors) {
  const featuresSectionMatch = cargoToml.match(/\[features\]([\s\S]*?)(?:\r?\n\[|$)/);
  if (!featuresSectionMatch) {
    errors.push(`Gate 4 FAIL: [features] table missing in ${crateLabel}/Cargo.toml`);
    return;
  }
  const featuresNoComments = featuresSectionMatch[1]
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, ""))
    .join("\n");
  const featureEntryRe = /^\s*([A-Za-z0-9_-]+)\s*=\s*\[([\s\S]*?)\]/gm;
  let featMatch;
  while ((featMatch = featureEntryRe.exec(featuresNoComments)) !== null) {
    const featName = featMatch[1];
    const featBody = featMatch[2];
    if (featName === "default" && featBody.trim().length > 0) {
      errors.push(
        `Gate 4 FAIL: ${crateLabel} default features must stay empty ([]), found [${featBody.trim()}]`
      );
    }
    if (featName !== "live-spark-mainnet" && /"(?:[A-Za-z0-9_-]+\/)?live-spark-mainnet"/.test(featBody)) {
      errors.push(`Gate 4 FAIL: ${crateLabel} feature '${featName}' must NOT enable live-spark-mainnet`);
    }
  }
}

/**
 * Gate 4 (`SEC-FC-08`): Zero Network::Mainnet or LiveSparkNetwork::Mainnet leak outside positive
 * `live-spark-mainnet` guards across BOTH `crates/adapter-wallet-spark` AND `crates/app-runtime`,
 * and zero `live-spark-mainnet` feature activation under `default` or bare `live-spark-sdk`.
 */
export function checkZeroMainnetLeakInStaging({
  adapterSrcFiles,
  adapterCargoToml,
  appRuntimeSrcFiles = [],
  appRuntimeCargoToml = null,
  appRuntimeLiveSparkFeatureTree = null,
}) {
  const errors = [];
  const MAINNET_CFG_ATTR_RE = /#\[\s*cfg\s*\(\s*feature\s*=\s*"live-spark-mainnet"\s*\)\s*\]/;
  // Matches positive `if cfg!(feature = "live-spark-mainnet")` while strictly rejecting `!cfg!(...)`.
  const MAINNET_CFG_MACRO_RE = /\bif\s+cfg!\s*\(\s*feature\s*=\s*"live-spark-mainnet"\s*\)/;
  const MAINNET_REF_RE = /\b(?:(?:breez_sdk_spark::)?Network|LiveSparkNetwork)::Mainnet\b/;

  checkCargoFeaturesNoMainnetLeak("crates/adapter-wallet-spark", adapterCargoToml, errors);
  if (appRuntimeCargoToml !== null) {
    checkCargoFeaturesNoMainnetLeak("crates/app-runtime", appRuntimeCargoToml, errors);
  }
  if (
    typeof appRuntimeLiveSparkFeatureTree === "string" &&
    /live-spark-mainnet/.test(appRuntimeLiveSparkFeatureTree)
  ) {
    errors.push(
      "Gate 4 FAIL: app-runtime --features live-spark-sdk unexpectedly activated live-spark-mainnet"
    );
  }

  const allCheckedSrcFiles = [...adapterSrcFiles, ...appRuntimeSrcFiles];

  for (const { relPath, content } of allCheckedSrcFiles) {
    const stripped = stripRustComments(content);
    const { prod } = splitRustProdAndTests(stripped);
    const maskedProd = maskRustStringAndCharLiterals(prod);
    const lines = prod.split(/\r?\n/);
    const maskedLines = maskedProd.split(/\r?\n/);

    // Track enclosing #[cfg(feature = "live-spark-mainnet")] or `if cfg!(feature = "live-spark-mainnet")` block brace depth.
    let pendingMainnetBlock = false;
    let mainnetBlockDepth = 0;
    let braceDepth = 0;

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const trimmed = line.trim();
      const maskedLine = maskedLines[idx] ?? "";
      const maskedTrimmed = maskedLine.trim();

      if (MAINNET_CFG_ATTR_RE.test(trimmed) || MAINNET_CFG_MACRO_RE.test(trimmed)) {
        pendingMainnetBlock = true;
      }

      const opens = (maskedLine.match(/\{/g) ?? []).length;
      const closes = (maskedLine.match(/\}/g) ?? []).length;

      if (MAINNET_REF_RE.test(maskedLine)) {
        const guardedByBlock = mainnetBlockDepth > 0 || pendingMainnetBlock;
        if (!guardedByBlock) {
          errors.push(
            `Gate 4 FAIL: Mainnet network reference at ${relPath}:${idx + 1} is NOT directly guarded by #[cfg(feature = "live-spark-mainnet")] or cfg!(feature = "live-spark-mainnet")`
          );
        }
      }

      const nextBraceDepth = braceDepth + opens - closes;
      if (pendingMainnetBlock) {
        if (opens > 0 && mainnetBlockDepth === 0) {
          if (nextBraceDepth > braceDepth) {
            mainnetBlockDepth = braceDepth + 1;
          }
          // Multi-line block transitions into mainnetBlockDepth; single-line `{ ... }` is consumed here.
          pendingMainnetBlock = false;
        } else if (opens === 0 && (maskedTrimmed.endsWith(",") || maskedTrimmed.endsWith(";"))) {
          // Single-line enum variant, match arm, or `;`-terminated statement consumed.
          pendingMainnetBlock = false;
        }
      }

      braceDepth = nextBraceDepth;
      if (mainnetBlockDepth > 0 && braceDepth < mainnetBlockDepth) {
        mainnetBlockDepth = 0;
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

function walkRsFiles(dirPath, repoRoot, out = []) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walkRsFiles(full, repoRoot, out);
    } else if (entry.isFile() && entry.name.endsWith(".rs")) {
      out.push({
        relPath: path.relative(repoRoot, full).replace(/\\/g, "/"),
        content: fs.readFileSync(full, "utf8"),
      });
    }
  }
  return out;
}

function runCargoTree(repoRoot, args) {
  return execFileSync("cargo", args, {
    cwd: repoRoot,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
}

export function runAllGates(repoRoot) {
  const defaultWorkspaceTree = runCargoTree(repoRoot, ["tree", "--offline", "--workspace"]);
  const nonWalletCrateTrees = {
    "core-protocol-engine": runCargoTree(repoRoot, ["tree", "--offline", "-p", "core-protocol-engine"]),
    "relay-server": runCargoTree(repoRoot, ["tree", "--offline", "-p", "relay-server"]),
    "core-custody": runCargoTree(repoRoot, ["tree", "--offline", "-p", "core-custody"]),
  };
  const liveSparkFeatureTree = runCargoTree(repoRoot, [
    "tree",
    "--offline",
    "-e",
    "features",
    "-p",
    "adapter-wallet-spark",
    "--features",
    "live-spark-sdk",
  ]);
  const liveSparkCrateTree = runCargoTree(repoRoot, [
    "tree",
    "--offline",
    "-p",
    "adapter-wallet-spark",
    "--features",
    "live-spark-sdk",
  ]);
  const appRuntimeLiveSparkFeatureTree = runCargoTree(repoRoot, [
    "tree",
    "--offline",
    "-e",
    "features",
    "-p",
    "app-runtime",
    "--features",
    "live-spark-sdk",
  ]);

  const allWorkspaceRs = [
    ...walkRsFiles(path.join(repoRoot, "crates"), repoRoot),
    ...walkRsFiles(path.join(repoRoot, "services"), repoRoot),
  ];
  const otherWorkspaceRsFiles = allWorkspaceRs.filter(
    (f) => f.relPath !== "crates/adapter-wallet-spark/src/live_spark.rs"
  );
  const adapterSrcFiles = walkRsFiles(
    path.join(repoRoot, "crates", "adapter-wallet-spark", "src"),
    repoRoot
  );
  const adapterCargoToml = fs.readFileSync(
    path.join(repoRoot, "crates", "adapter-wallet-spark", "Cargo.toml"),
    "utf8"
  );
  const appRuntimeSrcFiles = walkRsFiles(
    path.join(repoRoot, "crates", "app-runtime", "src"),
    repoRoot
  );
  const appRuntimeCargoToml = fs.readFileSync(
    path.join(repoRoot, "crates", "app-runtime", "Cargo.toml"),
    "utf8"
  );

  const g1 = checkWorkspaceBoundaryIsolation({
    defaultWorkspaceTree,
    nonWalletCrateTrees,
    liveSparkFeatureTree,
    otherWorkspaceRsFiles,
  });
  const g2 = checkForbiddenFeaturesAndCrates({ liveSparkFeatureTree, liveSparkCrateTree });
  const g3 = checkStaticBitcoinOnlySourceAudit({ adapterSrcFiles, adapterCargoToml });
  const g4 = checkZeroMainnetLeakInStaging({
    adapterSrcFiles,
    adapterCargoToml,
    appRuntimeSrcFiles,
    appRuntimeCargoToml,
    appRuntimeLiveSparkFeatureTree,
  });

  const errors = [...g1.errors, ...g2.errors, ...g3.errors, ...g4.errors];
  return { ok: errors.length === 0, errors };
}

const isMainModule =
  Boolean(process.argv[1]) &&
  (process.platform === "win32"
    ? fileURLToPath(import.meta.url).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
    : fileURLToPath(import.meta.url) === path.resolve(process.argv[1]));

if (isMainModule) {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const result = runAllGates(repoRoot);
  if (!result.ok) {
    for (const err of result.errors) {
      console.error(`FATAL: ${err}`);
    }
    process.exit(1);
  }
  console.log(
    "PASS: SEC-P3-05 / SEC-FC-08 Spark Bitcoin-only 4-gate audit succeeded (0 Spark in default/non-wallet, 0 boltz/forbidden features/openssl/aws-lc, reqwest strictly in platform-utils/breez-sdk-common, all 6 unconditional Config locks + validated lnurl_domain verified, 0 breez.tips in prod, 0 Mainnet leak across adapter-wallet-spark & app-runtime)"
  );
}
