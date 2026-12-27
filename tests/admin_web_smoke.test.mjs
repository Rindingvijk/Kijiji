import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import { computeSha384Sri, stampOrVerifyAdminWebSri } from "../scripts/build_admin_web_sri.mjs";
import { verifyAdminWebBundle } from "../scripts/verify_web_sri_and_csp.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const ADMIN_WEB_DIR = path.join(REPO_ROOT, "apps", "admin_web");
const STIFT_ICONS_DIR = path.join(REPO_ROOT, "design", "icons", "svg-stift");

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort();
}

function loadScriptInSandbox(relPath, extraGlobals = {}) {
  const fullPath = path.join(ADMIN_WEB_DIR, relPath);
  const code = fs.readFileSync(fullPath, "utf8");
  const sandbox = {
    TextEncoder,
    TextDecoder,
    URL,
    btoa: (str) => Buffer.from(str, "binary").toString("base64"),
    crypto: crypto.webcrypto,
    ...extraGlobals,
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  vm.runInNewContext(code, sandbox, { filename: fullPath });
  return sandbox;
}

// ==================== SECURITY, CSP, SRI & BRAND HYGIENE ====================

test("SEC-ADR06-04 / NEG-21: zero DOM-XSS sinks across apps/admin_web/**", () => {
  const files = walkFiles(ADMIN_WEB_DIR);
  assert.ok(files.length > 0, "Expected files in apps/admin_web");

  const forbiddenPatterns = [
    { name: "innerHTML", re: /\binnerHTML\b/ },
    { name: "outerHTML", re: /\bouterHTML\b/ },
    { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { name: "document.write", re: /\bdocument\.write\b/ },
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\b/ },
    { name: "javascript:", re: /javascript:/i },
  ];

  const inlineEventAttrRe = /\son[a-z]+\s*=/i;

  for (const full of files) {
    const rel = path.relative(REPO_ROOT, full).replace(/\\/g, "/");
    const content = fs.readFileSync(full, "utf8");

    for (const { name, re } of forbiddenPatterns) {
      assert.equal(re.test(content), false, `Forbidden DOM-XSS sink "${name}" found in ${rel}`);
    }

    if (/\.(?:html|svg)$/i.test(full)) {
      assert.equal(
        inlineEventAttrRe.test(content),
        false,
        `Forbidden inline event handler attribute (on*=) found in ${rel}`,
      );
    }
  }
});

test("OQ-008: zero browser storage APIs or cookies across apps/admin_web/**", () => {
  const files = walkFiles(ADMIN_WEB_DIR);
  const storagePatterns = [
    { name: "localStorage", re: /\blocalStorage\b/ },
    { name: "sessionStorage", re: /\bsessionStorage\b/ },
    { name: "indexedDB", re: /\bindexedDB\b/i },
    { name: "document.cookie", re: /\bdocument\.cookie\b/ },
  ];

  for (const full of files) {
    const rel = path.relative(REPO_ROOT, full).replace(/\\/g, "/");
    const content = fs.readFileSync(full, "utf8");
    for (const { name, re } of storagePatterns) {
      assert.equal(re.test(content), false, `Forbidden browser storage API "${name}" found in ${rel}`);
    }
  }
});

test("ADR-0007 §9.1: zero BTCMap branding anywhere in apps/admin_web/**", () => {
  const files = walkFiles(ADMIN_WEB_DIR);
  for (const full of files) {
    const rel = path.relative(REPO_ROOT, full).replace(/\\/g, "/");
    const content = fs.readFileSync(full, "utf8");
    assert.equal(/btcmap/i.test(content), false, `Forbidden "BTCMap" string found in ${rel}`);
  }
});

test("Zero external CDN URLs, external fonts, or remote asset links in apps/admin_web/**", () => {
  const files = walkFiles(ADMIN_WEB_DIR);
  const cdnRe =
    /(?:https?:\/\/|\/\/[a-z0-9.-]+\.[a-z]{2,}|unpkg\.com|gstatic\.com|fonts\.googleapis\.com|ajax\.googleapis\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|cdn\.skypack\.dev|esm\.sh)/gi;

  for (const full of files) {
    const rel = path.relative(REPO_ROOT, full).replace(/\\/g, "/");
    if (/\.(?:woff2|png|jpg|jpeg|webp)$/i.test(full)) {
      continue;
    }
    const content = fs.readFileSync(full, "utf8");
    if (full.endsWith(".svg")) {
      // Allow ONLY canonical XML namespace URI http://www.w3.org/2000/svg inside verbatim SVG icons
      const stripped = content.replace(/http:\/\/www\.w3\.org\/2000\/svg/g, "");
      assert.equal(cdnRe.test(stripped), false, `Unexpected external URL in SVG ${rel}`);
      cdnRe.lastIndex = 0;
      continue;
    }
    if (rel === "apps/admin_web/fonts/LICENSE-Public-Sans.txt") {
      // SIL OFL-1.1 license text requires upstream attribution URLs (not loaded by browser)
      const strippedLicense = content
        .replace(/https:\/\/github\.com\/uswds\/public-sans/g, "")
        .replace(/https:\/\/scripts\.sil\.org\/OFL/g, "");
      assert.equal(cdnRe.test(strippedLicense), false, `Unexpected external URL in ${rel}`);
      cdnRe.lastIndex = 0;
      continue;
    }
    assert.equal(cdnRe.test(content), false, `Forbidden external URL/CDN reference found in ${rel}`);
    cdnRe.lastIndex = 0;
  }
});

test("Strict /admin/* CSP meta tag, no-referrer, and zero inline <style>/<script> in index.html", () => {
  const html = fs.readFileSync(path.join(ADMIN_WEB_DIR, "index.html"), "utf8");
  const expectedCsp =
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

  assert.ok(
    html.includes(`<meta http-equiv="Content-Security-Policy" content="${expectedCsp}">`),
    "index.html must include the exact strict /admin/* Content-Security-Policy meta tag",
  );
  assert.ok(
    html.includes('<meta name="referrer" content="no-referrer">'),
    "index.html must include <meta name=\"referrer\" content=\"no-referrer\">",
  );
  assert.equal(/<style\b/i.test(html), false, "index.html must contain zero inline <style> blocks");
  assert.equal(/unsafe-inline/i.test(html), false, "index.html must contain zero unsafe-inline tokens");
  assert.equal(/unsafe-eval/i.test(html), false, "index.html must contain zero unsafe-eval tokens");
  assert.equal(/wasm-unsafe-eval/i.test(html), false, "index.html must contain zero wasm-unsafe-eval tokens");
  assert.equal(/\sstyle\s*=/i.test(html), false, "index.html must contain zero inline style attributes");
});

test("Valid SHA-384 SRI hashes and crossorigin=anonymous on every stylesheet & script in index.html", () => {
  const verifyRes = stampOrVerifyAdminWebSri(ADMIN_WEB_DIR, { verifyOnly: true });
  assert.equal(verifyRes.ok, true, `SRI verification failed: ${verifyRes.errors.join("; ")}`);

  const expectedAssets = [
    "styles/tokens.css",
    "styles/admin.css",
    "js/qr.js",
    "js/map_picker.js",
    "js/api.js",
    "js/app.js",
  ];
  const actualPaths = verifyRes.assets.map((a) => a.path);
  assert.deepEqual(actualPaths, expectedAssets);

  const html = fs.readFileSync(path.join(ADMIN_WEB_DIR, "index.html"), "utf8");
  for (const relAsset of expectedAssets) {
    const digest = computeSha384Sri(fs.readFileSync(path.join(ADMIN_WEB_DIR, relAsset)));
    assert.ok(
      html.includes(`integrity="${digest}"`),
      `index.html missing exact SHA-384 integrity digest for ${relAsset}`,
    );
  }
});

test("Canonical stift SVG icons are copied verbatim and every referenced icon exists", () => {
  const copiedIcons = fs
    .readdirSync(path.join(ADMIN_WEB_DIR, "icons"))
    .filter((f) => f.endsWith(".svg"))
    .sort();
  assert.ok(copiedIcons.length >= 20, "Expected canonical stift icons in apps/admin_web/icons/");

  for (const iconFile of copiedIcons) {
    const srcBytes = fs.readFileSync(path.join(STIFT_ICONS_DIR, iconFile));
    const dstBytes = fs.readFileSync(path.join(ADMIN_WEB_DIR, "icons", iconFile));
    assert.equal(
      dstBytes.includes(0x0d),
      false,
      `Icon apps/admin_web/icons/${iconFile} contains forbidden CR (0x0D) bytes (strict LF required)`,
    );
    const srcLf = Buffer.from(srcBytes.toString("utf8").replace(/\r\n/g, "\n").replace(/\r/g, "\n"), "utf8");
    assert.equal(
      Buffer.compare(srcLf, dstBytes),
      0,
      `Icon apps/admin_web/icons/${iconFile} is not LF-verbatim with design/icons/svg-stift/${iconFile}`,
    );
  }

  // Verify every newly added Slice 2 & Fase B (C-1.1) canonical icon exists verbatim
  const slice2Icons = [
    "graduation-cap.svg",
    "book.svg",
    "quiz.svg",
    "file.svg",
    "send.svg",
    "phone.svg",
    "certificate.svg",
    "arrow-up.svg",
    "arrow-down.svg",
    "checklist.svg",
    "tourist.svg",
    "eye.svg",
    "warning.svg",
  ];
  const faseBIcons = [
    "play.svg",
    "pause.svg",
    "headphones.svg",
    "video.svg",
    "padlock.svg",
    "calendar.svg",
    "mail.svg",
    "chevron-down.svg",
    "chevron-right.svg",
    "rewind-15.svg",
    "forward-15.svg",
  ];
  for (const iconFile of slice2Icons.concat(faseBIcons)) {
    assert.ok(copiedIcons.includes(iconFile), `Expected canonical stift icon ${iconFile} in apps/admin_web/icons/`);
  }

  // Verify every icon listed in app.js ALLOWED_ICONS exists on disk and all 11 Fase B icons are registered
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");
  const allowedMatch = appJs.match(/ALLOWED_ICONS\s*=\s*new Set\(\[([\s\S]*?)\]\)/);
  assert.ok(allowedMatch, "Expected ALLOWED_ICONS set in js/app.js");
  const names = [...allowedMatch[1].matchAll(/"([a-z0-9-]+)"/g)].map((m) => m[1]);
  assert.ok(names.length >= 69);
  for (const iconFile of faseBIcons) {
    const iconName = iconFile.replace(/\.svg$/, "");
    assert.ok(names.includes(iconName), `Expected Fase B icon "${iconName}" registered in ALLOWED_ICONS`);
  }
  for (const name of names) {
    assert.ok(
      fs.existsSync(path.join(ADMIN_WEB_DIR, "icons", `${name}.svg`)),
      `Referenced icon "${name}.svg" missing from apps/admin_web/icons/`,
    );
  }

  // Verify CI bundle verifier (scripts/verify_web_sri_and_csp.mjs) passes with zero errors
  const ciRes = verifyAdminWebBundle(REPO_ROOT);
  assert.equal(ciRes.ok, true, `verifyAdminWebBundle failed: ${ciRes.errors.join("; ")}`);

  // NB-R2-03: Ban reason input maxlength must be "32" (matching server 1..=32 reason code)
  assert.ok(
    /banReasonDraft[\s\S]{0,400}maxlength:\s*"32"|maxlength:\s*"32"[\s\S]{0,400}banReasonDraft/.test(appJs),
    "Expected ban reason input maxlength to be 32 (NB-R2-03)",
  );
  assert.equal(appJs.includes('maxlength: "160"'), false, "Legacy maxlength 160 must be removed");
});

// ==================== PURE-JS QR ENCODER VERIFICATION ====================

// Independent GF(256) syndrome & full ISO/IEC 18004 Byte-mode decoder to mathematically prove
// every generated QR matrix scans cleanly on real mobile cameras (Galaxy S24+ / Kijiji App).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) GF_EXP[i] = GF_EXP[i - 255];
}
function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function assertFinderPattern(modules, top, left) {
  const size = modules.length;
  for (let dr = -1; dr <= 7; dr += 1) {
    for (let dc = -1; dc <= 7; dc += 1) {
      const r = top + dr;
      const c = left + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const expected =
        inOuter &&
        (dr === 0 ||
          dr === 6 ||
          dc === 0 ||
          dc === 6 ||
          (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))
          ? 1
          : 0;
      assert.equal(modules[r][c], expected, `Finder mismatch at (${r},${c})`);
    }
  }
}

function decodeAndVerifyQr(qr, specs) {
  const { version, size, mask, modules } = qr;
  assert.equal(size, version * 4 + 17);
  assert.equal(modules.length, size);
  for (const row of modules) assert.equal(row.length, size);

  // 1. Finder patterns & white separators
  assertFinderPattern(modules, 0, 0);
  assertFinderPattern(modules, 0, size - 7);
  assertFinderPattern(modules, size - 7, 0);

  // 2. Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    assert.equal(modules[6][i], i % 2 === 0 ? 1 : 0, `Horizontal timing mismatch at col ${i}`);
    assert.equal(modules[i][6], i % 2 === 0 ? 1 : 0, `Vertical timing mismatch at row ${i}`);
  }

  // 3. Dark module
  assert.equal(modules[4 * version + 9][8], 1, "Fixed dark module must be 1");

  // 4. Format info copies match and decode to EC level M (0b00) + mask
  const tlCoords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  const splitCoords = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8], [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5], [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ];
  let fmtA = 0;
  let fmtB = 0;
  for (let i = 0; i < 15; i += 1) {
    fmtA = (fmtA << 1) | modules[tlCoords[i][0]][tlCoords[i][1]];
    fmtB = (fmtB << 1) | modules[splitCoords[i][0]][splitCoords[i][1]];
  }
  assert.equal(fmtA, fmtB, "Both format info copies must be identical");
  const unmaskedFmt = fmtA ^ 0x5412;
  // Verify BCH(15,5) remainder is 0
  let rem = unmaskedFmt;
  for (let i = 14; i >= 10; i -= 1) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  assert.equal(rem, 0, "Format info BCH(15,5) syndrome must be 0");
  const ecLevelBits = (unmaskedFmt >>> 13) & 0x3;
  const decodedMask = (unmaskedFmt >>> 10) & 0x7;
  assert.equal(ecLevelBits, 0b00, "EC level must be M (0b00)");
  assert.equal(decodedMask, mask, "Decoded mask must match reported mask");

  // 5. Version info for V7..V10
  const spec = specs[version];
  if (version >= 7) {
    let vA = 0;
    let vB = 0;
    for (let i = 17; i >= 0; i -= 1) {
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      vA = (vA << 1) | modules[a][b];
      vB = (vB << 1) | modules[b][a];
    }
    assert.equal(vA, vB, "Version info copies must match");
    assert.equal(vA >>> 12, version, "Version info top 6 bits must equal version");
    if (version === 7) assert.equal(vA, 0x07c94, "Version 7 BCH(18,6) must equal 0x07c94");
  }

  // 6. Build function mask to extract and unmask codeword bitstream
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
  const markRect = (r0, c0, r1, c1) => {
    for (let r = Math.max(0, r0); r <= Math.min(size - 1, r1); r += 1) {
      for (let c = Math.max(0, c0); c <= Math.min(size - 1, c1); c += 1) {
        isFunc[r][c] = 1;
      }
    }
  };
  markRect(0, 0, 8, 8);
  markRect(0, size - 8, 8, size - 1);
  markRect(size - 8, 0, size - 1, 8);
  for (let i = 0; i < size; i += 1) {
    isFunc[6][i] = 1;
    isFunc[i][6] = 1;
  }
  for (const rC of spec.align) {
    for (const cC of spec.align) {
      if ((rC === 6 && cC === 6) || (rC === 6 && cC === size - 7) || (rC === size - 7 && cC === 6)) continue;
      markRect(rC - 2, cC - 2, rC + 2, cC + 2);
      // Verify alignment pattern modules
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const expected = Math.max(Math.abs(dr), Math.abs(dc)) === 1 ? 0 : 1;
          assert.equal(modules[rC + dr][cC + dc], expected, `Alignment mismatch around (${rC},${cC})`);
        }
      }
    }
  }
  if (version >= 7) {
    markRect(size - 11, 0, size - 9, 5);
    markRect(0, size - 11, 5, size - 9);
  }

  const maskFn = (r, c) => {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  };

  const bits = [];
  let upward = true;
  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < size; step += 1) {
      const row = upward ? size - 1 - step : step;
      for (let offset = 0; offset < 2; offset += 1) {
        const col = rightCol - offset;
        if (isFunc[row][col]) continue;
        bits.push(modules[row][col] ^ (maskFn(row, col) ? 1 : 0));
      }
    }
    upward = !upward;
  }

  const blockDefs = [];
  for (const [count, len] of spec.blocks) {
    for (let i = 0; i < count; i += 1) blockDefs.push(len);
  }
  const totalCodewords = spec.totalData + blockDefs.length * spec.ecPerBlock;
  const codewords = new Uint8Array(totalCodewords);
  for (let i = 0; i < totalCodewords; i += 1) {
    let val = 0;
    for (let b = 0; b < 8; b += 1) val = (val << 1) | bits[i * 8 + b];
    codewords[i] = val;
  }

  // De-interleave blocks
  const dataBlocks = blockDefs.map((len) => new Uint8Array(len));
  const ecBlocks = blockDefs.map(() => new Uint8Array(spec.ecPerBlock));
  const maxDataLen = Math.max(...blockDefs);
  let pos = 0;
  for (let i = 0; i < maxDataLen; i += 1) {
    for (let b = 0; b < dataBlocks.length; b += 1) {
      if (i < dataBlocks[b].length) {
        dataBlocks[b][i] = codewords[pos++];
      }
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (let b = 0; b < ecBlocks.length; b += 1) {
      ecBlocks[b][i] = codewords[pos++];
    }
  }

  // Verify Reed-Solomon syndromes === 0 for every root alpha^k (0 <= k < ecPerBlock) on EVERY block!
  for (let b = 0; b < dataBlocks.length; b += 1) {
    const fullBlock = new Uint8Array(dataBlocks[b].length + ecBlocks[b].length);
    fullBlock.set(dataBlocks[b], 0);
    fullBlock.set(ecBlocks[b], dataBlocks[b].length);
    for (let k = 0; k < spec.ecPerBlock; k += 1) {
      const root = GF_EXP[k];
      let evalVal = 0;
      for (let j = 0; j < fullBlock.length; j += 1) {
        evalVal = gfMul(evalVal, root) ^ fullBlock[j];
      }
      assert.equal(evalVal, 0, `Reed-Solomon syndrome S_${k} non-zero in block ${b} (V${version})`);
    }
  }

  // Reconstruct Byte-mode UTF-8 payload
  const dataBytes = new Uint8Array(spec.totalData);
  let dPos = 0;
  for (const blk of dataBlocks) {
    dataBytes.set(blk, dPos);
    dPos += blk.length;
  }
  let bitPos = 0;
  const readBits = (n) => {
    let v = 0;
    for (let i = 0; i < n; i += 1) {
      const byteVal = dataBytes[bitPos >>> 3];
      v = (v << 1) | ((byteVal >>> (7 - (bitPos & 7))) & 1);
      bitPos += 1;
    }
    return v;
  };
  const mode = readBits(4);
  assert.equal(mode, 0x4, "Expected Byte mode indicator 0100");
  const len = readBits(version <= 9 ? 8 : 16);
  const decoded = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) decoded[i] = readBits(8);
  return new TextDecoder().decode(decoded);
}

test("Pure-JS QR encoder produces ISO-valid, RS-verified matrices for Workshop login URIs (V1..V10)", () => {
  const { KijijiQr } = loadScriptInSandbox("js/qr.js");

  // Exercise ALL Versions 1..10 including canonical Workshop login URIs and UTF-8 bytes
  const testCases = [
    { payload: "KIJIJI", expectedVersion: 1 },
    { payload: "kijiji-admin-v2-test", expectedVersion: 2 },
    { payload: "kijiji-admin-login://v1?c=0123456789", expectedVersion: 3 },
    { payload: "kijiji-admin-login://v1?relay=kimbo.org&c=0123456789abcdef", expectedVersion: 4 },
    {
      payload: "kijiji-admin-login://v1?relay=https%3A%2F%2Fkijiji.org&challenge=0123456789abcdef",
      expectedVersion: 5,
    },
    {
      payload:
        "kijiji-admin-login://v1?relay=https%3A%2F%2Fkimbo.example.org&challenge=abcdef0123456789&code=9104",
      expectedVersion: 6,
    },
    {
      payload:
        "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.rindingvijk.com&challenge=0123456789abcdef0123456789abcdef&code=4829",
      expectedVersion: 7,
    },
    {
      payload:
        "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.rindingvijk.com&challenge=" +
        "0123456789abcdef".repeat(3) +
        "&code=5192",
      expectedVersion: 8,
    },
    {
      payload:
        "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.rindingvijk.com&challenge=" +
        "a".repeat(88) +
        "&code=6204",
      expectedVersion: 9,
    },
    {
      payload:
        "kijiji-admin-login://v1?relay=https%3A%2F%2Fcommunity-relay.example.org&challenge=" +
        "a".repeat(64) +
        "&code=7351&extra=" +
        "b".repeat(40),
      expectedVersion: 10,
    },
  ];

  for (const tc of testCases) {
    const qr = KijijiQr.encode(tc.payload);
    assert.equal(qr.version, tc.expectedVersion, `Expected V${tc.expectedVersion} for length ${tc.payload.length}`);
    const roundTripped = decodeAndVerifyQr(qr, KijijiQr.VERSION_SPECS);
    assert.equal(roundTripped, tc.payload, "QR round-trip decoded string must match input byte-for-byte");
  }

  assert.throws(() => KijijiQr.encode("x".repeat(214)), {
    name: "RangeError",
    message: /213 bytes/,
  });

  // Verify renderToCanvas draws white quiet zone + Espresso dark modules
  const fillOps = [];
  const mockCanvas = {
    width: 0,
    height: 0,
    getContext() {
      return {
        imageSmoothingEnabled: true,
        fillStyle: "",
        fillRect(x, y, w, h) {
          fillOps.push({ color: this.fillStyle, x, y, w, h });
        },
      };
    },
  };
  const rendered = KijijiQr.renderToCanvas(
    mockCanvas,
    "kijiji-admin-login://v1?relay=https%3A%2F%2Frelay.rindingvijk.com&challenge=abcd1234&code=1234",
    { pixelSize: 240, quietZone: 4 },
  );
  assert.ok(mockCanvas.width > 0 && mockCanvas.width === mockCanvas.height);
  assert.equal(fillOps[0].color, "#FFFFFF", "First fill must paint white quiet zone");
  assert.ok(fillOps.slice(1).every((op) => op.color === "#1E1512"), "Modules must use Espresso #1E1512");
  assert.ok(fillOps.length > 200, "Rendered QR must draw dark modules");
  assert.equal(rendered.ecLevel, "M");
});

// ==================== MAP PICKER MATH & ZOOM LOCKS ====================

test("MapPicker radius presets, derived bounding box, Mercator round-trip, and strict tile URLs", () => {
  const { KijijiMapPicker } = loadScriptInSandbox("js/map_picker.js");

  assert.deepEqual(
    Array.from(KijijiMapPicker.RADIUS_PRESETS, (p) => [p.radiusMeters, p.minZoom, p.defaultZoom, p.maxZoom]),
    [
      [500, 15, 16, 17],
      [1000, 14, 15, 17],
      [5000, 12, 13, 17],
      [10000, 11, 13, 17],
    ],
  );

  const bbox = KijijiMapPicker.deriveBoundingBox(-1.1475, 36.9605, 5000);
  assert.equal(bbox.min_zoom, 12);
  assert.equal(bbox.default_zoom, 13);
  assert.equal(bbox.max_zoom, 17);
  assert.ok(bbox.min_lat < bbox.center_lat && bbox.center_lat < bbox.max_lat);
  assert.ok(bbox.min_lon < bbox.center_lon && bbox.center_lon < bbox.max_lon);
  assert.ok(bbox.max_lat - bbox.min_lat <= 1.00001);
  assert.ok(bbox.max_lon - bbox.min_lon <= 1.00001);

  const px = KijijiMapPicker.latLonToWorldPx(-1.1475, 36.9605, 15);
  const back = KijijiMapPicker.worldPxToLatLon(px.x, px.y, 15);
  assert.ok(Math.abs(back.lat - -1.1475) < 0.00002);
  assert.ok(Math.abs(back.lon - 36.9605) < 0.00002);

  assert.equal(KijijiMapPicker.buildTileUrl(15, 19748, 16488), "/tiles/15/19748/16488.png");
  assert.equal(KijijiMapPicker.buildTileUrl(9, 10, 10), null, "z < 10 must be rejected");
  assert.equal(KijijiMapPicker.buildTileUrl(18, 10, 10), null, "z > 17 must be rejected");
  assert.equal(KijijiMapPicker.buildTileUrl(10, -1, 0), null, "negative x must be rejected");
  assert.equal(KijijiMapPicker.buildTileUrl(10, 1024, 0), null, "x >= 2^z must be rejected");
});

// ==================== VOLATILE RAM API CLIENT & AUTH HEADERS ====================

test("Admin API keeps tokens strictly in volatile RAM, sends CSRF + NIP-98 headers, and wipes on pagehide", async () => {
  const listeners = new Map();
  const capturedCalls = [];

  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    addEventListener(name, fn) {
      listeners.set(name, fn);
    },
    async fetch(url, opts) {
      capturedCalls.push({ url, opts });
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "adm_0123456789abcdef0123456789abcdef",
              csrf_token: "csrf_abcdef0123456789",
              auth_method: "qr_app",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      if (url === "/api/v1/admin/auth/challenge") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({ challenge_id: "ch_001", challenge_hex: "aa".repeat(32) });
          },
        };
      }
      if (url === "/api/v1/admin/auth/login") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              session_token: "adm_fedcba9876543210fedcba9876543210",
              csrf_token: "csrf_nip07_token",
              auth_method: "nip07",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      return {
        ok: true,
        status: 200,
        async text() {
          return JSON.stringify({ ok: true });
        },
      };
    },
  });

  const api = sandbox.KijijiApi.createAdminApi();
  assert.equal(api.isAuthenticated(), false);

  // 1. Workshop QR poll approves session -> mutating PUT sends Bearer + X-Kijiji-Csrf
  await api.pollQrChallenge("ch_qr", "poll_secret_ram_only");
  assert.equal(api.isAuthenticated(), true);

  await api.putMapConfig({
    center_lat: -1.1475,
    center_lon: 36.9605,
    radius_meters: 5000,
    tile_proxy_enabled: true,
    osm_sync_enabled: true,
  });

  const qrPut = capturedCalls[capturedCalls.length - 1];
  assert.equal(qrPut.url, "/api/v1/admin/map/config");
  assert.equal(qrPut.opts.headers.Authorization, "Bearer adm_0123456789abcdef0123456789abcdef");
  assert.equal(qrPut.opts.headers["X-Kijiji-Csrf"], "csrf_abcdef0123456789");
  assert.equal(qrPut.opts.cache, "no-store");
  assert.deepEqual(JSON.parse(qrPut.opts.body), {
    center_lat_e5: -114750,
    center_lon_e5: 3696050,
    radius_meters: 5000,
    tile_proxy_enabled: true,
    osm_sync_enabled: true,
  });

  // 1b. Rejects NaN / out-of-range coordinates fail-closed before calling fetch
  await assert.rejects(
    () =>
      api.putMapConfig({
        center_lat: Number.NaN,
        center_lon: 36.9605,
        radius_meters: 5000,
        tile_proxy_enabled: true,
        osm_sync_enabled: false,
      }),
    (err) => err.code === "INVALID_COORDINATES",
  );

  // 1c. B5: postMemberBan sends { unban, reason? } matching AdminMemberBanRequest (zero `banned` key)
  const targetPubkey = "ab".repeat(32);
  await api.postMemberBan(targetPubkey, true, "spam_abuse");
  const banCall = capturedCalls[capturedCalls.length - 1];
  assert.equal(banCall.url, `/api/v1/admin/members/${targetPubkey}/ban`);
  assert.deepEqual(JSON.parse(banCall.opts.body), { unban: false, reason: "spam_abuse" });

  await api.postMemberBan(targetPubkey, false, "   ");
  const unbanCall = capturedCalls[capturedCalls.length - 1];
  assert.deepEqual(JSON.parse(unbanCall.opts.body), { unban: true });

  // 1d. B6: createInvite sends { role, max_uses, ttl_seconds } clamped to 300..=604800 (zero `ttl_hours` key)
  await api.createInvite({ role: "verified_merchant", max_uses: 5, ttl_hours: 48 });
  const invCall = capturedCalls[capturedCalls.length - 1];
  assert.equal(invCall.url, "/api/v1/admin/invites");
  assert.deepEqual(JSON.parse(invCall.opts.body), {
    role: "verified_merchant",
    max_uses: 5,
    ttl_seconds: 172800,
  });

  await api.createInvite({ role: "neighbor", max_uses: 999, ttl_hours: 999 });
  const clampedInvCall = capturedCalls[capturedCalls.length - 1];
  assert.deepEqual(JSON.parse(clampedInvCall.opts.body), {
    role: "neighbor",
    max_uses: 100,
    ttl_seconds: 604800,
  });

  // 2. pagehide immediately wipes volatile RAM session
  assert.equal(typeof listeners.get("pagehide"), "function", "Expected pagehide session-wipe listener");
  listeners.get("pagehide")();
  assert.equal(api.isAuthenticated(), false);

  // 3. NIP-07 login -> mutating PUT signs fresh NIP-98 kind:27235 with SHA-256 payload tag + CSRF
  let nip07SignCount = 0;
  sandbox.nostr = {
    async signEvent(ev) {
      nip07SignCount += 1;
      return { ...ev, pubkey: "11".repeat(32), id: "22".repeat(32), sig: "33".repeat(64) };
    },
  };
  await api.loginWithNip07();
  assert.equal(api.getAuthMeta().authMethod, "nip07");
  assert.equal(nip07SignCount, 1);

  await api.putMapConfig({
    center_lat: -1.1475,
    center_lon: 36.9605,
    radius_meters: 1000,
    tile_proxy_enabled: true,
    osm_sync_enabled: false,
  });
  assert.equal(nip07SignCount, 2);

  const nipPut = capturedCalls[capturedCalls.length - 1];
  assert.ok(nipPut.opts.headers.Authorization.startsWith("Nostr "));
  assert.equal(nipPut.opts.headers["X-Kijiji-Csrf"], "csrf_nip07_token");
  const signedEv = JSON.parse(
    Buffer.from(nipPut.opts.headers.Authorization.slice(6), "base64").toString("utf8"),
  );
  assert.equal(signedEv.kind, 27235);
  assert.deepEqual(signedEv.tags[0], ["u", "https://relay.example.community/api/v1/admin/map/config"]);
  assert.deepEqual(signedEv.tags[1], ["method", "PUT"]);
  const expectedSha = crypto.createHash("sha256").update(nipPut.opts.body).digest("hex");
  assert.deepEqual(signedEv.tags[2], ["payload", expectedSha]);

  // 3b. NB4: logout sends Bearer + X-Kijiji-Csrf with empty body and ZERO NIP-07 signing prompt
  const signCountBeforeLogout = nip07SignCount;
  await api.logout();
  assert.equal(nip07SignCount, signCountBeforeLogout, "Logout must not trigger NIP-07 signEvent popup");
  assert.equal(api.isAuthenticated(), false, "Logout must wipe volatile RAM session");
  const logoutCall = capturedCalls[capturedCalls.length - 1];
  assert.equal(logoutCall.url, "/api/v1/admin/auth/logout");
  assert.equal(logoutCall.opts.headers.Authorization, "Bearer adm_fedcba9876543210fedcba9876543210");
  assert.equal(logoutCall.opts.headers["X-Kijiji-Csrf"], "csrf_nip07_token");
  assert.equal(logoutCall.opts.body, undefined);

  // 4. Rejects malformed pubkeys fail-closed
  await assert.rejects(
    () => api.deleteMerchantStorefront("../etc/passwd"),
    (err) => err.code === "INVALID_HEX64",
  );
});

test("Wire-contract response normalizers match services/relay-server/src/admin_api/mod.rs (B2, B3, B4, B6, B7, NB1)", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");

  // B2: Map config normalization (e5 -> degrees, bbox fallback, fresh default fallback, configured_in_db)
  const dbCfg = N.normalizeMapConfig({
    configured_in_db: true,
    center_lat_e5: -114750,
    center_lon_e5: 3696050,
    radius_meters: 1000,
    tile_proxy_enabled: true,
    osm_sync_enabled: true,
  });
  assert.equal(dbCfg.configured_in_db, true);
  assert.equal(dbCfg.center_lat, -1.1475);
  assert.equal(dbCfg.center_lon, 36.9605);
  assert.equal(dbCfg.radius_meters, 1000);

  const bboxFallbackCfg = N.normalizeMapConfig({
    configured_in_db: false,
    center_lat_e5: null,
    center_lon_e5: null,
    bbox: { center_lat: 52.3702, center_lon: 4.8952 },
  });
  assert.equal(bboxFallbackCfg.configured_in_db, false);
  assert.equal(bboxFallbackCfg.center_lat, 52.3702);
  assert.equal(bboxFallbackCfg.center_lon, 4.8952);

  const freshCfg = N.normalizeMapConfig({});
  assert.equal(Number.isFinite(freshCfg.center_lat), true);
  assert.equal(Number.isFinite(freshCfg.center_lon), true);
  assert.equal(freshCfg.center_lat, -1.1475);
  assert.equal(freshCfg.center_lon, 36.935);

  // B3: external_osm_merchants key, has_storefront (zero Null Island), and linked_to_merchant_pubkey dedup
  const pubPinned = "11".repeat(32);
  const pubUnpinned = "22".repeat(32);
  const merch = N.normalizeMerchantsResponse({
    verified_merchants: [
      {
        merchant_pubkey: pubPinned,
        has_storefront: true,
        public_shop_lat_e5: -114750,
        public_shop_lon_e5: 3696050,
        landmark_label: "Market Square",
        shop_name: "Mama Asha Bakery",
        shop_category: "bakery",
        publish_public_pin: true,
        osm_node_id: 9001,
      },
      {
        merchant_pubkey: pubUnpinned,
        has_storefront: false,
        public_shop_lat_e5: null,
        public_shop_lon_e5: null,
        landmark_label: null,
        shop_name: null,
        shop_category: null,
        publish_public_pin: false,
        osm_node_id: null,
      },
    ],
    external_osm_merchants: [
      {
        id: "osm:9001",
        name: "Mama Asha Bakery (OSM)",
        category: "bakery",
        lat_e5: -114750,
        lon_e5: 3696050,
        osm_node_id: 9001,
        accepts_lightning: true,
        accepts_onchain: false,
        linked_to_merchant_pubkey: pubPinned,
      },
      {
        id: "osm:9002",
        name: "Kimbo Coffee Roasters",
        category: "cafe",
        lat_e5: -114900,
        lon_e5: 3696200,
        osm_node_id: 9002,
        accepts_lightning: true,
        accepts_onchain: true,
        linked_to_merchant_pubkey: null,
      },
    ],
  });

  assert.equal(merch.verified_merchants.length, 2);
  assert.equal(merch.verified_merchants[0].has_storefront, true);
  assert.equal(merch.verified_merchants[0].lat, -1.1475);
  assert.equal(merch.verified_merchants[1].has_storefront, false);
  assert.equal(merch.verified_merchants[1].lat, null, "Unpinned merchant must NOT coerce to Null Island (0, 0)");
  assert.equal(merch.verified_merchants[1].lon, null, "Unpinned merchant must NOT coerce to Null Island (0, 0)");

  assert.equal(merch.external_osm_merchants.length, 2);
  assert.equal(merch.external_osm_merchants[0].linked_to_merchant_pubkey, pubPinned);
  assert.equal(merch.external_osm_merchants[1].linked_to_merchant_pubkey, null);

  const pins = N.buildMapPins(merch.verified_merchants, merch.external_osm_merchants);
  assert.equal(pins.length, 2, "Map pins must exclude unpinned verified merchant AND already-linked OSM duplicate");
  assert.equal(pins[0].verified, true);
  assert.equal(pins[0].shop_pubkey, pubPinned);
  assert.equal(pins[1].verified, false);
  assert.equal(pins[1].osm_node_id, 9002);

  // B4: Member pubkey_hex64 normalization + primary_handle preservation
  const member = N.normalizeMember({
    pubkey_hex64: "AA".repeat(32),
    roles: ["VerifiedMerchant", "neighbor"],
    is_banned: false,
    primary_handle: "asha",
  });
  assert.equal(member.pubkey, "aa".repeat(32));
  assert.equal(member.primary_handle, "asha");
  assert.deepEqual(Array.from(member.roles), ["verified_merchant", "neighbor"]);

  // B6: INVITE_ROLES strictly limited to the 5 server-grantable roles
  assert.deepEqual(
    Array.from(N.INVITE_ROLES, (r) => r.id).sort(),
    ["educator", "neighbor", "probation_member", "program_member", "verified_merchant"],
  );

  // B7: Invite revoked boolean normalization
  const invRevoked = N.normalizeInvite({
    code_sha256: "cc".repeat(32),
    role: "neighbor",
    max_uses: 3,
    uses: 1,
    revoked: true,
    expires_at_unix: 1999999999,
  });
  assert.equal(invRevoked.revoked, true);
  assert.equal(invRevoked.used_count, 1);

  // NB1: OSM sync dropped_count vs filtered_out_count normalization
  assert.deepEqual(
    { ...N.extractOsmSyncCounts({ synced_count: 7, dropped_count: 3 }) },
    { syncedCount: 7, droppedCount: 3 },
  );
  assert.deepEqual(
    { ...N.extractOsmSyncCounts({ synced_count: 4, filtered_out_count: 2 }) },
    { syncedCount: 4, droppedCount: 2 },
  );
});

// ==================== SLICE 2: CLAIMS, SHOP INVITES & CLASSROOM API CONTRACTS ====================

test("ADR-0007 §10 & ADR-0006 §13: exact Slice 2 API payloads, ID validation, and NIP-07 event signing", async () => {
  const captured = [];
  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    addEventListener() {},
    nostr: {
      async signEvent(ev) {
        return {
          ...ev,
          pubkey: "aa".repeat(32),
          id: "bb".repeat(32),
          sig: "cc".repeat(64),
        };
      },
    },
    async fetch(url, opts) {
      captured.push({ url, method: opts.method, headers: opts.headers, body: opts.body });
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "adm_0123456789abcdef0123456789abcdef",
              csrf_token: "csrf_slice2_token",
              auth_method: "qr_app",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      return {
        ok: true,
        status: 200,
        async text() {
          return JSON.stringify({ ok: true });
        },
      };
    },
  });

  const api = sandbox.KijijiApi.createAdminApi();
  await api.pollQrChallenge("ch_slice2", "poll_secret_slice2");

  // 1. GET /api/v1/admin/merchants/claims
  await api.getMerchantClaims();
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, "/api/v1/admin/merchants/claims");

  // 2. POST /api/v1/admin/merchants/claims/{claim_id}/approve
  const validClaimId = "mcl_0123456789abcdef01234567";
  await api.approveMerchantClaim(validClaimId, {
    public_shop_lat_e5: -114750,
    public_shop_lon_e5: 3696050,
    shop_name: "Mama Asha Bakery",
    shop_category: "Bakery",
    landmark_label: "Market Square",
    review_reason: "Verified in person",
    unknown_extra_field: "must_be_stripped",
  });
  const approveCall = captured.at(-1);
  assert.equal(approveCall.method, "POST");
  assert.equal(approveCall.url, `/api/v1/admin/merchants/claims/${validClaimId}/approve`);
  assert.equal(approveCall.headers["X-Kijiji-Csrf"], "csrf_slice2_token");
  assert.deepEqual(JSON.parse(approveCall.body), {
    public_shop_lat_e5: -114750,
    public_shop_lon_e5: 3696050,
    shop_name: "Mama Asha Bakery",
    shop_category: "bakery",
    landmark_label: "Market Square",
    review_reason: "Verified in person",
  });

  // 1-click OSM approve with empty payload sends {} cleanly
  await api.approveMerchantClaim(validClaimId, {});
  assert.deepEqual(JSON.parse(captured.at(-1).body), {});

  // Rejects malformed claim_id fail-closed
  await assert.rejects(
    () => api.approveMerchantClaim("mcl_too_short", {}),
    (err) => err.code === "INVALID_CLAIM_ID",
  );
  await assert.rejects(
    () => api.approveMerchantClaim("srq_0123456789abcdef01234567", {}),
    (err) => err.code === "INVALID_CLAIM_ID",
  );

  // 3. POST /api/v1/admin/merchants/claims/{claim_id}/reject
  await api.rejectMerchantClaim(validClaimId, "Could not verify ownership in person");
  const rejectCall = captured.at(-1);
  assert.equal(rejectCall.method, "POST");
  assert.equal(rejectCall.url, `/api/v1/admin/merchants/claims/${validClaimId}/reject`);
  assert.deepEqual(JSON.parse(rejectCall.body), {
    review_reason: "Could not verify ownership in person",
  });

  await assert.rejects(
    () => api.rejectMerchantClaim(validClaimId, "   "),
    (err) => err.code === "INVALID_REVIEW_REASON",
  );

  // 4. POST /api/v1/admin/merchants/shop-invite (OSM-linked + non-OSM + null-coord fail-closed)
  await api.createShopInvite({
    osm_node_id: 90012345,
    shop_name: "Kimbo Coffee Roasters",
    shop_category: "Cafe",
    public_shop_lat_e5: -114900,
    public_shop_lon_e5: 3696200,
    landmark_label: "Main Market St",
    ttl_hours: 48,
  });
  const osmShopInv = captured.at(-1);
  assert.equal(osmShopInv.method, "POST");
  assert.equal(osmShopInv.url, "/api/v1/admin/merchants/shop-invite");
  assert.deepEqual(JSON.parse(osmShopInv.body), {
    osm_node_id: 90012345,
    shop_name: "Kimbo Coffee Roasters",
    shop_category: "cafe",
    public_shop_lat_e5: -114900,
    public_shop_lon_e5: 3696200,
    landmark_label: "Main Market St",
    ttl_seconds: 172800,
  });

  // Non-OSM shop invite omits osm_node_id and clamps ttl_seconds strictly to 300..=604800
  await api.createShopInvite({
    shop_name: "Corner Tailors",
    public_shop_lat_e5: -115000,
    public_shop_lon_e5: 3696300,
    landmark_label: "Next to Bus Stage",
    ttl_seconds: 9999999,
  });
  assert.deepEqual(JSON.parse(captured.at(-1).body), {
    shop_name: "Corner Tailors",
    shop_category: "merchant",
    public_shop_lat_e5: -115000,
    public_shop_lon_e5: 3696300,
    landmark_label: "Next to Bus Stage",
    ttl_seconds: 604800,
  });

  await assert.rejects(
    () =>
      api.createShopInvite({
        shop_name: "Bad Coords Shop",
        public_shop_lat_e5: null,
        public_shop_lon_e5: 3696300,
        landmark_label: "Nowhere",
      }),
    (err) => err.code === "INVALID_COORDINATES",
  );

  // 5. GET /api/v1/admin/classroom
  await api.getClassroom();
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, "/api/v1/admin/classroom");

  // 6. signNostrEventNip07 + POST /api/v1/admin/classroom/publish
  const signedCourse = await api.signNostrEventNip07({
    kind: 30004,
    created_at: 1735130000,
    tags: [
      ["-"],
      ["d", "community-tour"],
      ["title", "Community Tour"],
      ["role", "tourist"],
    ],
    content: "Welcome visitors!",
  });
  assert.equal(signedCourse.kind, 30004);
  assert.equal(signedCourse.pubkey, "aa".repeat(32));
  assert.equal(signedCourse.sig, "cc".repeat(64));

  await api.publishClassroomEvent({ ...signedCourse, unexpected_field: 123 });
  const pubCall = captured.at(-1);
  assert.equal(pubCall.method, "POST");
  assert.equal(pubCall.url, "/api/v1/admin/classroom/publish");
  assert.deepEqual(JSON.parse(pubCall.body), { event: JSON.parse(JSON.stringify(signedCourse)) });

  await assert.rejects(
    () => api.publishClassroomEvent({ ...signedCourse, kind: 1 }),
    (err) => err.code === "INVALID_CLASSROOM_KIND",
  );

  // 7. POST /api/v1/admin/classroom/sign-requests
  await api.createClassroomSignRequest({
    kind: 30023,
    tags: [
      ["-"],
      ["d", "wallet-backup-101"],
      ["title", "Wallet Backup 101"],
    ],
    content: "# Backup Guide\n- Write down your 12 words on paper.",
    summary_label: "Lesson: Wallet Backup 101",
    extra_key: "stripped",
  });
  const srqCall = captured.at(-1);
  assert.equal(srqCall.method, "POST");
  assert.equal(srqCall.url, "/api/v1/admin/classroom/sign-requests");
  assert.deepEqual(JSON.parse(srqCall.body), {
    kind: 30023,
    tags: [
      ["-"],
      ["d", "wallet-backup-101"],
      ["title", "Wallet Backup 101"],
    ],
    content: "# Backup Guide\n- Write down your 12 words on paper.",
    summary_label: "Lesson: Wallet Backup 101",
  });

  // 8. GET /api/v1/admin/classroom/sign-requests/pending
  await api.getPendingSignRequests();
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, "/api/v1/admin/classroom/sign-requests/pending");

  // 9. DELETE /api/v1/admin/classroom/sign-requests/{req_id}
  const validReqId = "srq_fedcba9876543210fedcba98";
  await api.cancelClassroomSignRequest(validReqId);
  const cancelCall = captured.at(-1);
  assert.equal(cancelCall.method, "DELETE");
  assert.equal(cancelCall.url, `/api/v1/admin/classroom/sign-requests/${validReqId}`);

  await assert.rejects(
    () => api.cancelClassroomSignRequest("mcl_0123456789abcdef01234567"),
    (err) => err.code === "INVALID_SIGN_REQUEST_ID",
  );
});

// ==================== SLICE 2: KIND:30004, KIND:30023, QUIZSCHEMAV1 & SAFE MARKDOWN ====================

test("ADR-0006 §13.2: kind:30004 role tags (incl. tourist), kind:30023 QuizSchemaV1, raw-HTML blocker & DOM-only Markdown preview", () => {
  const createdNodes = [];
  const makeMockEl = (tag) => {
    const node = {
      tagName: tag.toUpperCase(),
      className: "",
      textContent: "",
      children: [],
      appendChild(ch) {
        this.children.push(ch);
        return ch;
      },
      replaceChildren(...next) {
        this.children = next;
      },
    };
    createdNodes.push(node);
    return node;
  };

  const sandbox = loadScriptInSandbox("js/app.js", {
    document: {
      readyState: "complete",
      getElementById() {
        return null;
      },
      createElement: makeMockEl,
      createTextNode(t) {
        return { nodeType: 3, textContent: String(t) };
      },
    },
  });
  const N = sandbox.KijijiAdminNormalizers;

  // 1. Exact 9-role Classroom allowlist matching ADR-0006 §13.2
  assert.deepEqual(
    Array.from(N.CLASSROOM_ROLES, (r) => r.id),
    [
      "tourist",
      "probation_member",
      "neighbor",
      "program_member",
      "verified_merchant",
      "educator",
      "moderator",
      "board_admin",
      "owner",
    ],
  );
  assert.equal(N.CLASSROOM_ROLES[0].highlight, true, "Tourist role must be highlighted for Visitors Welcome");

  // 2. kind:30004 Course builder emits ["-" ], ["d"], ["title"], ["description"], ["role", ...], ["educator"], ordered ["a", ...]
  const educatorPk = "11".repeat(32);
  const lessonRef1 = `30023:${educatorPk}:welcome-walk`;
  const lessonRef2 = `30023:${educatorPk}:paying-with-lightning`;
  const courseDraft = N.buildCourseEventDraft({
    slug: "community-tour",
    title: "Community Tour",
    description: "An open walking guide for visiting tourists and neighbors.",
    allowedRoles: new Set(["tourist", "neighbor", "unknown_ignored_role"]),
    educatorPubkey: educatorPk,
    lessonRefs: [lessonRef1, lessonRef2],
    createdAt: 1735130100,
  });

  assert.equal(courseDraft.event.kind, 30004);
  assert.equal(courseDraft.event.created_at, 1735130100);
  assert.deepEqual(Array.from(courseDraft.event.tags, (t) => Array.from(t)), [
    ["-"],
    ["d", "community-tour"],
    ["title", "Community Tour"],
    ["description", "An open walking guide for visiting tourists and neighbors."],
    ["role", "tourist"],
    ["role", "neighbor"],
    ["educator", educatorPk],
    ["a", lessonRef1],
    ["a", lessonRef2],
  ]);
  assert.equal(courseDraft.summary_label, "Course: Community Tour");

  // Course with 0 valid roles fails closed
  assert.throws(
    () =>
      N.buildCourseEventDraft({
        slug: "no-roles",
        title: "No Roles",
        description: "Missing roles",
        allowedRoles: [],
      }),
    /at least one allowed role/i,
  );

  // 3. kind:30023 Lesson builder with QuizSchemaV1 matching crates/core-types/src/models.rs
  const lessonDraft = N.buildLessonEventDraft({
    slug: "paying-with-lightning",
    title: "Paying Local Shops with Lightning",
    summary: "How to pay a local Kijiji merchant in seconds.",
    courseSlug: "community-tour",
    duration: "5 min",
    format: "Quiz",
    content: "# Paying Locally\n\n## Steps\n- Scan the shop QR code\n- Confirm the satoshi amount",
    attachQuiz: true,
    passThresholdPct: 80,
    questions: [
      {
        id: "q1",
        prompt_plain_text: "What should you check before paying a Lightning invoice?",
        choices: [
          { id: "a", text_plain_text: "The merchant name and exact amount" },
          { id: "b", text_plain_text: "Nothing at all" },
        ],
        correct_choice_id: "a",
        explanation_plain_text: "Always verify the amount and recipient before confirming.",
      },
      {
        id: "q2",
        prompt_plain_text: "Where do your private wallet keys live?",
        choices: [
          { id: "a", text_plain_text: "Strictly on your own device" },
          { id: "b", text_plain_text: "On the community server" },
        ],
        correct_choice_id: "a",
        explanation_plain_text: "",
      },
    ],
    createdAt: 1735130200,
  });

  assert.equal(lessonDraft.event.kind, 30023);
  const tagPairs = Array.from(lessonDraft.event.tags, (t) => Array.from(t));
  assert.deepEqual(tagPairs.slice(0, 7), [
    ["-"],
    ["d", "paying-with-lightning"],
    ["title", "Paying Local Shops with Lightning"],
    ["summary", "How to pay a local Kijiji merchant in seconds."],
    ["course", "community-tour"],
    ["duration", "5 min"],
    ["format", "Quiz"],
  ]);
  assert.equal(tagPairs[7][0], "quiz_json");

  const parsedQuiz = JSON.parse(tagPairs[7][1]);
  assert.deepEqual(parsedQuiz, {
    schema_version: "1",
    quiz_id: "quiz-paying-with-lightning",
    pass_threshold_pct: 80,
    questions: [
      {
        id: "q1",
        prompt_plain_text: "What should you check before paying a Lightning invoice?",
        choices: [
          { id: "a", text_plain_text: "The merchant name and exact amount" },
          { id: "b", text_plain_text: "Nothing at all" },
        ],
        correct_choice_id: "a",
        explanation_plain_text: "Always verify the amount and recipient before confirming.",
      },
      {
        id: "q2",
        prompt_plain_text: "Where do your private wallet keys live?",
        choices: [
          { id: "a", text_plain_text: "Strictly on your own device" },
          { id: "b", text_plain_text: "On the community server" },
        ],
        correct_choice_id: "a",
      },
    ],
  });

  // 4. Raw HTML / script injection rejected across Markdown, descriptions, and quiz text
  for (const bad of [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<b>raw html</b>",
    "javascript:alert(1)",
    "data:text/html,boom",
    "onclick=steal()",
  ]) {
    assert.equal(N.detectRawHtmlOrScript(bad).ok, false, `Expected raw HTML/script rejection for "${bad}"`);
  }
  assert.equal(N.detectRawHtmlOrScript("# Safe Title\n- 2 < 5 sats\nData: 2026 summary").ok, true);

  assert.throws(
    () =>
      N.buildLessonEventDraft({
        slug: "xss-test",
        title: "Safe Title",
        content: "# Hello\n<img src=x onerror=alert(1)>",
      }),
    /Raw HTML/i,
  );

  // NB-SF-02: Bare angle brackets in benign titles (e.g. "Lightning Fees < 1 sat") produce clean <= 96-char summary_label
  const angleLesson = N.buildLessonEventDraft({
    slug: "lightning-fees-under-1-sat",
    title: "Lightning Fees < 1 sat",
    content: "# Low Fees\nLightning fees are often < 1 sat on local community hops.",
    createdAt: 1735130300,
  });
  assert.equal(angleLesson.summary_label, "Lesson: Lightning Fees 1 sat");
  assert.equal(/[<>]/.test(angleLesson.summary_label), false);
  assert.ok(angleLesson.summary_label.length <= 96);

  const angleCourse = N.buildCourseEventDraft({
    slug: "fees-under-1-sat-course",
    title: "Lightning Fees < 1 sat > 0 " + "x".repeat(90),
    description: "Understanding tiny local routing fees.",
    allowedRoles: ["neighbor"],
    createdAt: 1735130300,
  });
  assert.equal(/[<>]/.test(angleCourse.summary_label), false);
  assert.ok(angleCourse.summary_label.length <= 96);
  assert.ok(angleCourse.summary_label.startsWith("Course: Lightning Fees 1 sat 0 "));

  // 5. Safe DOM-only Markdown preview renders strictly via createElement + textContent (ZERO innerHTML)
  const previewContainer = makeMockEl("div");
  N.renderSafeMarkdownPreview(
    previewContainer,
    "# Main Heading\n\n## Section Two\n- Item A\n- <script>alert(1)</script>\n\nPlain paragraph line.",
  );
  assert.equal(previewContainer.children.length, 4);
  assert.equal(previewContainer.children[0].tagName, "H2");
  assert.equal(previewContainer.children[0].textContent, "Main Heading");
  assert.equal(previewContainer.children[1].tagName, "H3");
  assert.equal(previewContainer.children[1].textContent, "Section Two");
  assert.equal(previewContainer.children[2].tagName, "UL");
  assert.equal(previewContainer.children[2].children[0].textContent, "Item A");
  assert.equal(previewContainer.children[2].children[1].textContent, "<script>alert(1)</script>");
  assert.equal(previewContainer.children[3].tagName, "P");
  assert.equal(previewContainer.children[3].textContent, "Plain paragraph line.");
  assert.equal("innerHTML" in previewContainer, false, "Preview container must never touch innerHTML");

  // 6. Merchant Claim & Classroom normalizers match exact ADR wire schemas
  const claim = N.normalizeMerchantClaim({
    claim_id: "mcl_0123456789abcdef01234567",
    claimant_pubkey: "DD".repeat(32),
    osm_node_id: 445566,
    requested_shop_name: "Solar Tech Repair",
    requested_category: "electronics",
    requested_landmark: "Near Clock Tower",
    requested_lat_e5: -114750,
    requested_lon_e5: 3696050,
    steward_note: "Ask for Juma at the counter",
    status: "pending",
    reviewed_by_pubkey: null,
    review_reason: "",
    created_at_unix: 1735130000,
    updated_at_unix: 1735130000,
  });
  assert.equal(claim.claimant_pubkey, "dd".repeat(32));
  assert.equal(claim.lat, -1.1475);
  assert.equal(claim.lon, 36.9605);
  assert.equal(claim.steward_note, "Ask for Juma at the counter");

  const classroom = N.normalizeClassroomResponse({
    courses: [
      {
        d_slug: "community-tour",
        title: "Community Tour",
        description: "Tour",
        allowed_roles: ["tourist", "neighbor"],
        lesson_refs: [lessonRef1],
        author_pubkey: educatorPk,
        created_at: 1735130100,
        event_id: "ee".repeat(32),
      },
    ],
    lessons: [
      {
        d_slug: "welcome-walk",
        title: "Welcome Walk",
        summary: "Walk around town",
        course_slug: "community-tour",
        duration: "5 min",
        format: "Reading",
        content: "# Welcome",
        has_quiz: false,
        quiz_json: null,
        author_pubkey: educatorPk,
        created_at: 1735130100,
        event_id: "ff".repeat(32),
      },
    ],
    pending_sign_requests: [
      {
        req_id: "srq_0123456789abcdef01234567",
        kind: 30004,
        summary_label: "Course: Community Tour",
        d_slug: "community-tour",
        tags: [["-"], ["d", "community-tour"]],
        content: "Tour",
        created_at_unix: 1735130100,
        expires_at_unix: 1735130700,
      },
    ],
  });
  assert.equal(classroom.courses.length, 1);
  assert.deepEqual(Array.from(classroom.courses[0].allowed_roles), ["tourist", "neighbor"]);
  assert.equal(classroom.lessons.length, 1);
  assert.equal(classroom.pending_sign_requests.length, 1);
  assert.equal(classroom.pending_sign_requests[0].req_id, "srq_0123456789abcdef01234567");
});

// ==================== SPRINT G (ADR-0006 §14.1): CLASSROOM COVER UPLOADER & CSP-SAFE PREVIEW ====================

test("ADR-0006 §14.1: zero blob:, createObjectURL, inline style, or CRLF line endings in apps/admin_web/** assets", () => {
  const files = walkFiles(ADMIN_WEB_DIR);
  const cspViolationPatterns = [
    { name: "blob:", re: /\bblob:/i },
    { name: "createObjectURL", re: /\bcreateObjectURL\b/ },
    { name: "inline style attribute", re: /\sstyle\s*=/i },
    { name: "inline <style>", re: /<style\b/i },
    { name: "JS .style mutation", re: /\.style(?:\s*=|\.[a-z])/ },
    { name: 'setAttribute("style")', re: /setAttribute\s*\(\s*["']style["']/i },
  ];

  for (const full of files) {
    const rel = path.relative(REPO_ROOT, full).replace(/\\/g, "/");
    const rawBytes = fs.readFileSync(full);
    const content = rawBytes.toString("utf8");

    if (/\.(?:html|css|js|svg|txt)$/i.test(full)) {
      assert.equal(
        rawBytes.includes(0x0d),
        false,
        `CR/CRLF (0x0D) byte detected in ${rel} (strict LF required across all admin_web text & SVG assets)`,
      );
    }
    if (/\.(?:html|css|js)$/i.test(full)) {
      for (const { name, re } of cspViolationPatterns) {
        assert.equal(re.test(content), false, `Forbidden CSP/style regression "${name}" found in ${rel}`);
      }
    }
  }
});

test("ADR-0006 §14.1: uploadClassroomCover (valid JPEG QR + NIP-98 ArrayBuffer SHA-256, rejects SVG & > 2 MiB)", async () => {
  const jpegBytes = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
  const expectedBodySha = crypto.createHash("sha256").update(jpegBytes).digest("hex");
  const serverSha = "ab".repeat(32);
  const serverUrl = `https://media.example/blossom/${serverSha}`;

  const captured = [];
  let serverOverrideResponse = null;

  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    addEventListener() {},
    async fetch(url, opts) {
      captured.push({ url, opts });
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "adm_0123456789abcdef0123456789abcdef",
              csrf_token: "csrf_cover_qr_token",
              auth_method: "qr_app",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      if (url === "/api/v1/admin/auth/challenge") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({ challenge_id: "ch_cover_nip07" });
          },
        };
      }
      if (url === "/api/v1/admin/auth/login") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              session_token: "adm_fedcba9876543210fedcba9876543210",
              csrf_token: "csrf_cover_nip07_token",
              auth_method: "nip07",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      if (url === "/api/v1/admin/classroom/cover-upload") {
        const body = serverOverrideResponse || {
          sha256: serverSha,
          url: serverUrl,
          mime: "image/jpeg",
          size_bytes: jpegBytes.byteLength,
        };
        return {
          ok: true,
          status: 201,
          async text() {
            return JSON.stringify(body);
          },
        };
      }
      return { ok: true, status: 200, async text() { return "{}"; } };
    },
  });

  const api = sandbox.KijijiApi.createAdminApi();
  await api.pollQrChallenge("ch_qr_cover", "poll_secret_cover");

  // 1. Valid JPEG upload via QR session sends raw binary body + Content-Type + Bearer + X-Kijiji-Csrf
  const validJpegFile = {
    type: "image/jpeg",
    size: jpegBytes.byteLength,
    async arrayBuffer() {
      return jpegBytes.buffer.slice(jpegBytes.byteOffset, jpegBytes.byteOffset + jpegBytes.byteLength);
    },
  };
  const qrUploaded = await api.uploadClassroomCover(validJpegFile);
  assert.deepEqual(
    { ...qrUploaded },
    {
      sha256: serverSha,
      url: serverUrl,
      mime: "image/jpeg",
      size_bytes: jpegBytes.byteLength,
    },
  );
  const qrCall = captured.at(-1);
  assert.equal(qrCall.url, "/api/v1/admin/classroom/cover-upload");
  assert.equal(qrCall.opts.method, "POST");
  assert.equal(qrCall.opts.headers["Content-Type"], "image/jpeg");
  assert.equal(qrCall.opts.headers.Authorization, "Bearer adm_0123456789abcdef0123456789abcdef");
  assert.equal(qrCall.opts.headers["X-Kijiji-Csrf"], "csrf_cover_qr_token");
  assert.equal(qrCall.opts.credentials, "same-origin");
  assert.equal(qrCall.opts.cache, "no-store");
  assert.deepEqual(Buffer.from(qrCall.opts.body), Buffer.from(jpegBytes));

  // 2. Rejects SVG MIME fail-closed BEFORE calling fetch
  const callCountBeforeInvalid = captured.length;
  await assert.rejects(
    () =>
      api.uploadClassroomCover({
        type: "image/svg+xml",
        size: 32,
        async arrayBuffer() {
          return new TextEncoder().encode("<svg></svg>").buffer;
        },
      }),
    (err) => err.code === "INVALID_COVER_MIME",
  );
  assert.equal(captured.length, callCountBeforeInvalid, "SVG upload must fail closed before fetch");

  // 3. Rejects > 2 MiB fail-closed BEFORE calling fetch
  const tooLargeSize = 2 * 1024 * 1024 + 1;
  await assert.rejects(
    () =>
      api.uploadClassroomCover({
        type: "image/jpeg",
        size: tooLargeSize,
        async arrayBuffer() {
          return new Uint8Array(tooLargeSize).buffer;
        },
      }),
    (err) => err.code === "COVER_TOO_LARGE",
  );
  assert.equal(captured.length, callCountBeforeInvalid, "> 2 MiB upload must fail closed before fetch");

  // 4. Rejects 0-byte empty file fail-closed BEFORE calling fetch
  await assert.rejects(
    () =>
      api.uploadClassroomCover({
        type: "image/png",
        size: 0,
        async arrayBuffer() {
          return new ArrayBuffer(0);
        },
      }),
    (err) => err.code === "INVALID_COVER_SIZE",
  );
  assert.equal(captured.length, callCountBeforeInvalid, "Empty file must fail closed before fetch");

  // 5. Rejects non-Blossom / mismatched response URL fail-closed
  serverOverrideResponse = {
    sha256: serverSha,
    url: "https://evil.example/not-blossom/cover.jpg",
    mime: "image/jpeg",
    size_bytes: jpegBytes.byteLength,
  };
  await assert.rejects(
    () => api.uploadClassroomCover(validJpegFile),
    (err) => err.code === "INVALID_COVER_URL",
  );
  serverOverrideResponse = null;

  // 6. NIP-07 session sends fresh NIP-98 header with SHA-256 payload computed over exact ArrayBuffer bytes
  sandbox.nostr = {
    async signEvent(ev) {
      return { ...ev, pubkey: "11".repeat(32), id: "22".repeat(32), sig: "33".repeat(64) };
    },
  };
  await api.loginWithNip07();
  const nipUploaded = await api.uploadClassroomCover(validJpegFile);
  assert.equal(nipUploaded.url, serverUrl);
  const nipCall = captured.at(-1);
  assert.ok(nipCall.opts.headers.Authorization.startsWith("Nostr "));
  assert.equal(nipCall.opts.headers["Content-Type"], "image/jpeg");
  const signedNip98 = JSON.parse(
    Buffer.from(nipCall.opts.headers.Authorization.slice(6), "base64").toString("utf8"),
  );
  assert.equal(signedNip98.kind, 27235);
  assert.deepEqual(signedNip98.tags[0], [
    "u",
    "https://relay.example.community/api/v1/admin/classroom/cover-upload",
  ]);
  assert.deepEqual(signedNip98.tags[1], ["method", "POST"]);
  assert.deepEqual(signedNip98.tags[2], ["payload", expectedBodySha]);
});

test("ADR-0006 §14.1: fetchClassroomCoverDataUrl (valid data:image/jpeg;base64,... & rejects svg+xml)", async () => {
  const validSha = "cd".repeat(32);
  const jpegBytes = Uint8Array.from([0xff, 0xd8, 0xff, 0xdb, 0x00, 0x43, 0x00, 0x08]);
  const expectedDataUrl = "data:image/jpeg;base64," + Buffer.from(jpegBytes).toString("base64");

  class MockFileReader {
    readAsDataURL(blob) {
      Promise.resolve()
        .then(async () => {
          const ab = typeof blob.arrayBuffer === "function" ? await blob.arrayBuffer() : new ArrayBuffer(0);
          const b64 = Buffer.from(new Uint8Array(ab)).toString("base64");
          const mime = blob.forceDataUrlMime ?? blob.type ?? "application/octet-stream";
          this.result = `data:${mime};base64,${b64}`;
          if (typeof this.onload === "function") this.onload();
        })
        .catch((err) => {
          this.error = err;
          if (typeof this.onerror === "function") this.onerror(err);
        });
    }
  }

  let nextResponseFactory = () => ({
    ok: true,
    status: 200,
    headers: { get: (k) => (k.toLowerCase() === "content-type" ? "image/jpeg" : null) },
    async blob() {
      return {
        type: "image/jpeg",
        size: jpegBytes.byteLength,
        async arrayBuffer() {
          return jpegBytes.buffer.slice(jpegBytes.byteOffset, jpegBytes.byteOffset + jpegBytes.byteLength);
        },
      };
    },
  });

  const captured = [];
  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    FileReader: MockFileReader,
    addEventListener() {},
    async fetch(url, opts) {
      captured.push({ url, opts });
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "adm_0123456789abcdef0123456789abcdef",
              csrf_token: "csrf_cover_fetch",
              auth_method: "qr_app",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      return nextResponseFactory();
    },
  });

  const api = sandbox.KijijiApi.createAdminApi();
  await api.pollQrChallenge("ch_qr_fetch", "poll_secret_fetch");

  // 1. Valid JPEG returns strict data:image/jpeg;base64,... via FileReader (never blob:)
  const dataUrl = await api.fetchClassroomCoverDataUrl(validSha);
  assert.equal(dataUrl, expectedDataUrl);
  assert.ok(dataUrl.startsWith("data:image/jpeg;base64,"));
  assert.equal(dataUrl.startsWith("blob:"), false);
  const fetchCall = captured.at(-1);
  assert.equal(fetchCall.url, `/api/v1/admin/classroom/covers/${validSha}`);
  assert.equal(fetchCall.opts.method, "GET");
  assert.equal(fetchCall.opts.headers.Authorization, "Bearer adm_0123456789abcdef0123456789abcdef");
  assert.equal(fetchCall.opts.headers.Accept, "image/*");

  // 2. Rejects invalid / uppercase / traversal sha256 fail-closed before calling fetch
  const countBeforeBadSha = captured.length;
  for (const badSha of ["not-a-hex", "AB".repeat(32), "../etc/passwd", "a".repeat(63)]) {
    await assert.rejects(
      () => api.fetchClassroomCoverDataUrl(badSha),
      (err) => err.code === "INVALID_HEX64",
    );
  }
  assert.equal(captured.length, countBeforeBadSha);

  // 3. Rejects Content-Type: image/svg+xml fail-closed
  nextResponseFactory = () => ({
    ok: true,
    status: 200,
    headers: { get: (k) => (k.toLowerCase() === "content-type" ? "image/svg+xml" : null) },
    async blob() {
      const svg = new TextEncoder().encode("<svg onload=alert(1)></svg>");
      return { type: "image/svg+xml", size: svg.byteLength, async arrayBuffer() { return svg.buffer; } };
    },
  });
  await assert.rejects(
    () => api.fetchClassroomCoverDataUrl(validSha),
    (err) => err.code === "INVALID_COVER_MIME",
  );

  // 4. Rejects disguised SVG Data URL produced by FileReader even if Content-Type header was omitted
  nextResponseFactory = () => ({
    ok: true,
    status: 200,
    headers: { get: () => null },
    async blob() {
      const svg = new TextEncoder().encode("<svg></svg>");
      return {
        type: "",
        forceDataUrlMime: "image/svg+xml",
        size: svg.byteLength,
        async arrayBuffer() {
          return svg.buffer;
        },
      };
    },
  });
  await assert.rejects(
    () => api.fetchClassroomCoverDataUrl(validSha),
    (err) => err.code === "INVALID_COVER_DATA_URL",
  );

  // 5. Standalone NIP-07 fallback (no Bearer token) signs fresh NIP-98 GET header
  api.wipeSession();
  sandbox.nostr = {
    async signEvent(ev) {
      return { ...ev, pubkey: "11".repeat(32), id: "22".repeat(32), sig: "33".repeat(64) };
    },
  };
  nextResponseFactory = () => ({
    ok: true,
    status: 200,
    headers: { get: (k) => (k.toLowerCase() === "content-type" ? "image/jpeg" : null) },
    async blob() {
      return {
        type: "image/jpeg",
        size: jpegBytes.byteLength,
        async arrayBuffer() {
          return jpegBytes.buffer.slice(jpegBytes.byteOffset, jpegBytes.byteOffset + jpegBytes.byteLength);
        },
      };
    },
  });
  const nipDataUrl = await api.fetchClassroomCoverDataUrl(validSha);
  assert.equal(nipDataUrl, expectedDataUrl);
  const nipGetCall = captured.at(-1);
  assert.ok(nipGetCall.opts.headers.Authorization.startsWith("Nostr "));
  const nipGetEv = JSON.parse(
    Buffer.from(nipGetCall.opts.headers.Authorization.slice(6), "base64").toString("utf8"),
  );
  assert.equal(nipGetEv.kind, 27235);
  assert.deepEqual(nipGetEv.tags[0], [
    "u",
    `https://relay.example.community/api/v1/admin/classroom/covers/${validSha}`,
  ]);
  assert.deepEqual(nipGetEv.tags[1], ["method", "GET"]);
});

test("ADR-0006 §14.1: buildCourseEventDraft emits ['image', blossomUrl] and rejects external non-blossom cover URLs", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");
  const coverSha = "ef".repeat(32);
  const validBlossomCover = `https://media.example/blossom/${coverSha}`;

  // 1. Valid canonical Blossom cover URL emits exact ["image", "https://media.example/blossom/<64hex>"] tag
  const draft = N.buildCourseEventDraft({
    slug: "bitcoin-basics",
    title: "Bitcoin Basics",
    description: "Practical introduction to self-custody.",
    cover_image_url: validBlossomCover,
    allowedRoles: ["tourist", "neighbor"],
    createdAt: 1735200000,
  });

  const tags = Array.from(draft.event.tags, (t) => Array.from(t));
  assert.equal(draft.event.kind, 30004);
  assert.deepEqual(
    tags.find((t) => t[0] === "image"),
    ["image", validBlossomCover],
  );
  assert.equal(N.extractBlossomCoverSha256(validBlossomCover), coverSha);

  // 2. Rejects external non-blossom, insecure http, query/fragment/userinfo/port, data:, and malformed cover URLs
  const forbiddenCovers = [
    "https://evil.example/cover.jpg",
    "https://imgur.com/abc123.png",
    `http://media.example/blossom/${coverSha}`,
    `https://media.example/blossom/${coverSha}?tracker=1`,
    `https://media.example/blossom/${coverSha}#frag`,
    `https://media.example:8443/blossom/${coverSha}`,
    `https://user@media.example/blossom/${coverSha}`,
    `https://media.example/blossom/${coverSha}.jpg`,
    `https://MEDIA.EXAMPLE/blossom/${coverSha}`,
    "https://media.example/blossom/not-64-hex",
    "data:image/jpeg;base64,/9j/4AAQ",
    "javascript:alert(1)",
  ];
  for (const badCover of forbiddenCovers) {
    assert.throws(
      () =>
        N.buildCourseEventDraft({
          slug: "bad-cover-course",
          title: "Bad Cover Course",
          description: "Must fail closed",
          cover_image_url: badCover,
          allowedRoles: ["neighbor"],
        }),
      /Blossom HTTPS URL/i,
      `Expected buildCourseEventDraft to reject non-Blossom cover URL: ${badCover}`,
    );
  }

  // 3. normalizeClassroomCourse preserves valid Blossom cover_image_url and strips untrusted external URLs to null
  const normalizedGood = N.normalizeClassroomCourse({
    d_slug: "bitcoin-basics",
    title: "Bitcoin Basics",
    description: "Desc",
    cover_image_url: validBlossomCover,
    allowed_roles: ["neighbor"],
    lesson_refs: [],
    author_pubkey: "11".repeat(32),
    created_at: 1735200000,
    event_id: "22".repeat(32),
  });
  assert.equal(normalizedGood.cover_image_url, validBlossomCover);

  const normalizedBad = N.normalizeClassroomCourse({
    d_slug: "external-tracker",
    title: "External Tracker",
    description: "Desc",
    cover_image_url: "https://tracker.evil/pixel.png",
    allowed_roles: ["neighbor"],
    lesson_refs: [],
    author_pubkey: "11".repeat(32),
    created_at: 1735200000,
    event_id: "22".repeat(32),
  });
  assert.equal(normalizedBad.cover_image_url, null);
});

// ==================== MASTER-SHELL & CLASSROOM STUDIO (UNIFIED UX) ====================

test("Master-Shell helpers: NIP-19 pubkeyHexToNpub (canonical test vector), formatNpubShort, formatRelayHost, and computeProfileInitials", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");

  // Official NIP-19 specification vector
  const npub = N.pubkeyHexToNpub("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d");
  assert.equal(npub, "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6");

  // Non-hex inputs pass through safely without throwing
  assert.equal(N.pubkeyHexToNpub("not-hex"), "not-hex");

  // Short formatting for bottom-left sidebar profile card
  const shortNpub = N.formatNpubShort("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d");
  assert.equal(shortNpub, "npub180cvv0\u2026yjh6w6");

  // Relay host formatting strips scheme and trailing slash
  assert.equal(N.formatRelayHost("https://relay.example.community/"), "relay.example.community");
  assert.equal(N.formatRelayHost("wss://relay.local:8080"), "relay.local:8080");
  assert.equal(N.formatRelayHost(""), "local-relay");

  // Avatar initials computation from handle or primary role
  assert.equal(N.computeProfileInitials("@mama_asha", "owner"), "MA");
  assert.equal(N.computeProfileInitials("juma", "board_admin"), "JU");
  assert.equal(N.computeProfileInitials("", "board_admin"), "BA");
  assert.equal(N.computeProfileInitials("", "owner"), "OW");
});

test("Classroom Studio helpers: Course cover presets, Notion-style Markdown <-> Blocks round-trip, and .md HTML sanitizer", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");

  // 1. Course cover presets exist on disk & deterministic fallback matching
  assert.equal(N.COURSE_COVER_PRESETS.length, 4);
  for (const preset of N.COURSE_COVER_PRESETS) {
    assert.ok(
      fs.existsSync(path.join(ADMIN_WEB_DIR, preset.src)),
      `Missing cover preset asset on disk: apps/admin_web/${preset.src}`,
    );
  }
  assert.equal(N.resolveCourseCover({ d_slug: "community-tour", title: "Community Tour" }), "assets/cover_village.png");
  assert.equal(N.resolveCourseCover({ d_slug: "merchant-pos", title: "Merchant POS" }), "assets/cover_market.png");
  assert.equal(N.resolveCourseCover({ d_slug: "family-savings", title: "Bitcoin Savings" }), "assets/cover_savings.jpg");
  assert.equal(
    N.resolveCourseCover({ d_slug: "custom-course", title: "Custom" }, { "custom-course": "assets/cover_market.png" }),
    "assets/cover_market.png",
  );

  // Relative preset path is strictly rejected as kind:30004 ["image", ...] tag (must upload to Blossom per ADR-0006 §14.1)
  assert.throws(
    () =>
      N.buildCourseEventDraft({
        slug: "market-guide",
        title: "Market Guide",
        description: "Local market tips",
        coverImage: "assets/cover_market.png",
        allowedRoles: ["neighbor"],
        createdAt: 1735130500,
      }),
    /Blossom HTTPS URL/i,
  );

  // Canonical Blossom URL emitted cleanly on kind:30004
  const blossomPresetUrl = `https://media.example/blossom/${"aa".repeat(32)}`;
  const withBlossomCover = N.buildCourseEventDraft({
    slug: "market-guide",
    title: "Market Guide",
    description: "Local market tips",
    cover_image_url: blossomPresetUrl,
    allowedRoles: ["neighbor"],
    createdAt: 1735130500,
  });
  const tags = Array.from(withBlossomCover.event.tags, (t) => Array.from(t));
  assert.ok(tags.some((t) => t[0] === "image" && t[1] === blossomPresetUrl));

  // 2. Bidirectional Notion Markdown <-> Blocks conversion (headings, callouts, quotes, lists, checklists, code, divider)
  const sampleMd = [
    "# Welcome",
    "",
    "> [!TIP]",
    "> Always back up your 12 words on paper.",
    "",
    "> Community trust grows locally.",
    "",
    "- [x] Verify merchant name",
    "- [ ] Confirm satoshi amount",
    "",
    "- Scan QR",
    "- Tap Pay",
    "",
    "1. Open app",
    "2. Tap Send",
    "",
    "```txt",
    "lnbc100n1...",
    "```",
    "",
    "---",
  ].join("\n");

  const blocks = N.markdownToNotionBlocks(sampleMd);
  assert.deepEqual(
    Array.from(blocks, (b) => b.type),
    ["heading1", "callout", "quote", "checklist", "bullet_list", "numbered_list", "code", "divider"],
  );
  assert.equal(blocks[1].tone, "tip");
  assert.equal(blocks[3].items.length, 2);
  assert.equal(blocks[3].items[0].checked, true);

  const roundTripped = N.notionBlocksToMarkdown(blocks);
  assert.ok(roundTripped.includes("# Welcome"));
  assert.ok(roundTripped.includes("> [!TIP]"));
  assert.ok(roundTripped.includes("- [x] Verify merchant name"));
  assert.ok(roundTripped.includes("---"));

  // 3. Imported .md sanitizer removes raw HTML/scripts and extracts title
  const cleanedRaw = N.sanitizeImportedMarkdown("<script>alert(1)</script>Safe <b>text</b>");
  assert.equal(N.detectRawHtmlOrScript(cleanedRaw).ok, true);

  const imported = N.parseMarkdownImport(
    "# Safe Guide\n\n<script>alert(1)</script>Hello <b>world</b>!\n\n- Step one",
    "guide.md",
  );
  assert.equal(imported.title, "Safe Guide");
  assert.equal(imported.hadUnsafeHtml, true);
  assert.equal(N.detectRawHtmlOrScript(imported.markdown).ok, true);
});

test("SEC-ADM-01 / SEC-ADM-02 / SEC-ADM-03: adversarial .md import size cap, fixed-point HTML/script sanitizer, and strict cover src validation", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");

  // 1. SEC-ADM-01: Rejects > 64 KiB Markdown imports fail-closed
  const oversizedMd = "# Big\n\n" + "a".repeat(64 * 1024 + 1);
  assert.throws(
    () => N.parseMarkdownImport(oversizedMd, "huge.md"),
    /64 KB/i,
    "Expected parseMarkdownImport to reject payloads > 64 KiB",
  );

  // 2. SEC-ADM-02: Adversarial nested/obfuscated/unclosed HTML, whitespace closing tags, bare script/data URIs & inline handlers
  const adversarialPayloads = [
    "<<img >img src=x onerror=alert(1)>Safe paragraph",
    "<<script>script>alert(1)</script >\nSafe line after script",
    "<<script>script>alert(1)\nSafe line after unclosed nested script",
    "<script>evil()</script\n>\nSafe after newline close tag",
    "Before\n<img src=x onerror=alert(1)\nAfter unclosed img",
    "Click javascript:alert(1) or vbscript:msgbox(1) or data:text/html;base64,PHNjcmlwdD4= or data:image/svg+xml,<svg/> now",
    "Inline onclick=alert(1) and onmouseover = steal() text",
    "Nested <scr<script>ipt>boom()</scr</script>ipt> ok",
  ];
  for (const payload of adversarialPayloads) {
    const res = N.parseMarkdownImport(payload, "adversarial.md");
    assert.equal(
      N.detectRawHtmlOrScript(res.markdown).ok,
      true,
      `Sanitized markdown failed detectRawHtmlOrScript for payload: ${payload} -> got: ${res.markdown}`,
    );
    assert.equal(
      N.detectRawHtmlOrScript(res.title).ok,
      true,
      `Sanitized title failed detectRawHtmlOrScript for payload: ${payload}`,
    );
  }

  // Adversarial filename fallback is sanitized and capped at <= 128 chars
  const evilFileRes = N.parseMarkdownImport(
    "Plain lesson body without h1 heading.",
    "<img src=x onerror=alert(1)>_" + "x".repeat(160) + ".md",
  );
  assert.equal(N.detectRawHtmlOrScript(evilFileRes.title).ok, true);
  assert.ok(evilFileRes.title.length <= 128);

  // 3. SEC-ADM-03: isSafeDisplayCoverSrc strict allowlist
  assert.equal(N.isSafeDisplayCoverSrc("assets/cover_village.png"), true);
  assert.equal(N.isSafeDisplayCoverSrc("assets/cover_savings.jpg"), true);
  assert.equal(N.isSafeDisplayCoverSrc("data:image/png;base64,iVBORw0KGgo="), true);
  assert.equal(N.isSafeDisplayCoverSrc("data:image/jpeg;base64,/9j/4AAQ"), true);
  assert.equal(N.isSafeDisplayCoverSrc("data:image/webp;base64,UklGRh4="), true);

  const rejectedCoverSrcs = [
    "assets/icon.svg",
    "data:image/svg+xml;base64,PHN2Zz4=",
    "javascript:alert(1)",
    "https://evil.example/cover.png",
    "blob:https://relay.example/1234",
    "../secret.png",
    "assets/../secret.png",
    "assets/..png",
    "assets/.png",
    "ASSETS/COVER.PNG",
    "assets/cover.PNG",
    "assets/cover.v1.png",
    "",
    null,
  ];
  for (const badSrc of rejectedCoverSrcs) {
    assert.equal(
      N.isSafeDisplayCoverSrc(badSrc),
      false,
      `Expected isSafeDisplayCoverSrc to reject "${String(badSrc)}"`,
    );
  }
});

// ==================== SPRINT H (ADR-0006 §15): SLICE 3 PROFILE, TOWNSQUARE, CHATS & GOVERNANCE ====================

test("ADR-0006 §15.2–§15.4: Slice 3 API client endpoints, dual auth, gsq_ & group-* fail-closed validation", async () => {
  const jpegBytes = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
  const expectedMediaSha = crypto.createHash("sha256").update(jpegBytes).digest("hex");
  const serverMediaSha = "de".repeat(32);
  const serverMediaUrl = `https://media.example/blossom/${serverMediaSha}`;
  const expectedDataUrl = "data:image/jpeg;base64," + Buffer.from(jpegBytes).toString("base64");

  class MockFileReader {
    readAsDataURL(blob) {
      Promise.resolve()
        .then(async () => {
          const ab = typeof blob.arrayBuffer === "function" ? await blob.arrayBuffer() : new ArrayBuffer(0);
          const b64 = Buffer.from(new Uint8Array(ab)).toString("base64");
          const mime = blob.forceDataUrlMime ?? blob.type ?? "application/octet-stream";
          this.result = `data:${mime};base64,${b64}`;
          if (typeof this.onload === "function") this.onload();
        })
        .catch((err) => {
          this.error = err;
          if (typeof this.onerror === "function") this.onerror(err);
        });
    }
  }

  const captured = [];
  let mediaGetFactory = () => ({
    ok: true,
    status: 200,
    headers: { get: (k) => (k.toLowerCase() === "content-type" ? "image/jpeg" : null) },
    async blob() {
      return {
        type: "image/jpeg",
        size: jpegBytes.byteLength,
        async arrayBuffer() {
          return jpegBytes.buffer.slice(jpegBytes.byteOffset, jpegBytes.byteOffset + jpegBytes.byteLength);
        },
      };
    },
  });

  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    FileReader: MockFileReader,
    addEventListener() {},
    async fetch(url, opts) {
      captured.push({ url, method: opts.method, headers: opts.headers, body: opts.body, opts });
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "adm_0123456789abcdef0123456789abcdef",
              csrf_token: "csrf_slice3_token",
              auth_method: "qr_app",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      if (url === "/api/v1/admin/auth/challenge") {
        return { ok: true, status: 200, async text() { return JSON.stringify({ challenge_id: "ch_s3" }); } };
      }
      if (url === "/api/v1/admin/auth/login") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              session_token: "adm_fedcba9876543210fedcba9876543210",
              csrf_token: "csrf_s3_nip07",
              auth_method: "nip07",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      if (url === "/api/v1/admin/profile/media-upload") {
        return {
          ok: true,
          status: 201,
          async text() {
            return JSON.stringify({
              sha256: serverMediaSha,
              url: serverMediaUrl,
              mime: "image/jpeg",
              size_bytes: jpegBytes.byteLength,
            });
          },
        };
      }
      if (url.startsWith("/api/v1/admin/profile/media/")) {
        return mediaGetFactory();
      }
      return { ok: true, status: 200, async text() { return JSON.stringify({ ok: true }); } };
    },
  });

  const api = sandbox.KijijiApi.createAdminApi();
  await api.pollQrChallenge("ch_s3_qr", "poll_secret_s3");

  // 1. Profile endpoints
  await api.getCommunityProfile();
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, "/api/v1/admin/profile");

  await api.putCommunityProfile({
    display_name: "Kimbo Circular Village",
    description: "Local Bitcoin circular economy",
    welcome_message: "Karibu Kimbo!",
    contact: "stewards@kimbo.example",
    default_language: "sw",
    default_currency: "kes",
    tourist_can_post_general: true,
    market_categories: ["Fresh Produce", "Crafts"],
    avatar_image_url: serverMediaUrl,
    banner_image_url: null,
    forbidden_extra_field: "must_be_stripped",
  });
  const profPut = captured.at(-1);
  assert.equal(profPut.method, "PUT");
  assert.equal(profPut.url, "/api/v1/admin/profile");
  assert.equal(profPut.headers["X-Kijiji-Csrf"], "csrf_slice3_token");
  assert.deepEqual(JSON.parse(profPut.body), {
    display_name: "Kimbo Circular Village",
    description: "Local Bitcoin circular economy",
    welcome_message: "Karibu Kimbo!",
    contact: "stewards@kimbo.example",
    default_language: "sw",
    default_currency: "KES",
    tourist_can_post_general: true,
    market_categories: ["Fresh Produce", "Crafts"],
    avatar_image_url: serverMediaUrl,
    banner_image_url: null,
  });

  // Rejects external non-Blossom avatar URL & empty market_categories fail-closed
  await assert.rejects(
    () =>
      api.putCommunityProfile({
        display_name: "Bad Avatar",
        description: "",
        welcome_message: "",
        contact: "",
        default_language: "en",
        default_currency: "KES",
        tourist_can_post_general: false,
        market_categories: ["Goods"],
        avatar_image_url: "https://evil.example/avatar.jpg",
      }),
    (err) => err.code === "BLOSSOM_ORIGIN_INSECURE",
  );
  await assert.rejects(
    () =>
      api.putCommunityProfile({
        display_name: "Empty Cats",
        description: "",
        welcome_message: "",
        contact: "",
        default_language: "en",
        default_currency: "KES",
        tourist_can_post_general: false,
        market_categories: [],
      }),
    (err) => err.code === "INVALID_MARKET_CATEGORIES",
  );

  // Profile media upload (QR Bearer+CSRF) + CSP-safe Data URL fetch
  const validJpegFile = {
    type: "image/jpeg",
    size: jpegBytes.byteLength,
    async arrayBuffer() {
      return jpegBytes.buffer.slice(jpegBytes.byteOffset, jpegBytes.byteOffset + jpegBytes.byteLength);
    },
  };
  const uploadedMedia = await api.uploadProfileMedia(validJpegFile);
  assert.equal(uploadedMedia.sha256, serverMediaSha);
  assert.equal(uploadedMedia.url, serverMediaUrl);
  assert.equal(captured.at(-1).url, "/api/v1/admin/profile/media-upload");
  assert.equal(captured.at(-1).headers["Content-Type"], "image/jpeg");

  const fetchedDataUrl = await api.fetchProfileMediaDataUrl(serverMediaSha);
  assert.equal(fetchedDataUrl, expectedDataUrl);
  assert.equal(captured.at(-1).url, `/api/v1/admin/profile/media/${serverMediaSha}`);

  // Rejects SVG profile media upload & traversal sha256 before fetch
  const callsBeforeBadMedia = captured.length;
  await assert.rejects(
    () =>
      api.uploadProfileMedia({
        type: "image/svg+xml",
        size: 16,
        async arrayBuffer() { return new TextEncoder().encode("<svg/>").buffer; },
      }),
    (err) => err.code === "INVALID_COVER_MIME",
  );
  await assert.rejects(
    () => api.fetchProfileMediaDataUrl("../secret"),
    (err) => err.code === "INVALID_HEX64",
  );
  assert.equal(captured.length, callsBeforeBadMedia);

  // 2. Townsquare endpoints
  const evId1 = "11".repeat(32);
  const evId2 = "22".repeat(32);
  const evId3 = "33".repeat(32);
  await api.getAdminTownsquare();
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, "/api/v1/admin/townsquare");

  await api.removeTownsquarePost(evId1, "Spam post");
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, `/api/v1/admin/townsquare/posts/${evId1}/remove`);
  assert.deepEqual(JSON.parse(captured.at(-1).body), { reason: "Spam post" });

  await assert.rejects(
    () => api.removeTownsquarePost(evId1, "   "),
    (err) => err.code === "INVALID_REASON",
  );

  await api.dismissTownsquareReport(evId1, "No policy violation");
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, `/api/v1/admin/townsquare/reports/${evId1}/dismiss`);
  assert.deepEqual(JSON.parse(captured.at(-1).body), { reason: "No policy violation" });

  await api.putTownsquarePolicy(true);
  assert.equal(captured.at(-1).method, "PUT");
  assert.equal(captured.at(-1).url, "/api/v1/admin/townsquare/policy");
  assert.deepEqual(JSON.parse(captured.at(-1).body), { tourist_can_post_general: true });

  await api.putAnnouncementPins([evId1, evId2]);
  assert.equal(captured.at(-1).method, "PUT");
  assert.equal(captured.at(-1).url, "/api/v1/admin/townsquare/announcements/pins");
  assert.deepEqual(JSON.parse(captured.at(-1).body), { event_ids: [evId1, evId2] });

  await assert.rejects(
    () => api.putAnnouncementPins([evId1, evId2, evId3]),
    (err) => err.code === "INVALID_ANNOUNCEMENT_PINS",
  );
  await assert.rejects(
    () => api.putAnnouncementPins([evId1, evId1]),
    (err) => err.code === "INVALID_ANNOUNCEMENT_PINS",
  );

  const signedAnn = {
    id: evId1,
    pubkey: "aa".repeat(32),
    created_at: 1735200000,
    kind: 1,
    tags: [["-"], ["h", "announcements"], ["t", "announcement"]],
    content: "Market opens at 8am!",
    sig: "bb".repeat(64),
    extra_key: "stripped",
  };
  await api.publishTownsquareAnnouncement(signedAnn, true);
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, "/api/v1/admin/townsquare/announcements/publish");
  const annBody = JSON.parse(captured.at(-1).body);
  assert.equal(annBody.pin, true);
  assert.equal("extra_key" in annBody.event, false);
  assert.equal(annBody.event.kind, 1);

  await assert.rejects(
    () => api.publishTownsquareAnnouncement({ ...signedAnn, kind: 30078 }, false),
    (err) => err.code === "INVALID_ANNOUNCEMENT_KIND",
  );

  // 3. Chats (NIP-29) endpoints
  const validSlug = "group-bakers-0123456789abcdef0123";
  await api.getAdminChats();
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, "/api/v1/admin/chats");

  const signedGroup = {
    id: evId2,
    pubkey: "aa".repeat(32),
    created_at: 1735200010,
    kind: 30078,
    tags: [["-"], ["d", `kijiji/group/${validSlug}/${"aa".repeat(32)}`]],
    content: JSON.stringify({ slug: validSlug, name: "Bakers", access_mode: "open_community" }),
    sig: "cc".repeat(64),
    extra_key: "stripped",
  };
  await api.publishOfficialGroup(signedGroup);
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, "/api/v1/admin/chats/groups/publish");
  const grpBody = JSON.parse(captured.at(-1).body);
  assert.equal(grpBody.event.kind, 30078);
  assert.equal("extra_key" in grpBody.event, false);

  await api.archiveCommunityGroup(validSlug, "Spam flooding");
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, `/api/v1/admin/chats/groups/${validSlug}/archive`);
  assert.deepEqual(JSON.parse(captured.at(-1).body), { reason: "Spam flooding" });

  await api.restoreCommunityGroup(validSlug, "Board reviewed and cleared");
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, `/api/v1/admin/chats/groups/${validSlug}/restore`);
  assert.deepEqual(JSON.parse(captured.at(-1).body), { reason: "Board reviewed and cleared" });

  await api.getGroupMessages(validSlug);
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, `/api/v1/admin/chats/groups/${validSlug}/messages`);

  await api.removeGroupMessage(evId3, "Abusive message");
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, `/api/v1/admin/chats/messages/${evId3}/remove`);
  assert.deepEqual(JSON.parse(captured.at(-1).body), { reason: "Abusive message" });

  // E2EE / private channel wall: rejects board-private, program-mothers, merchants, #group-foo, traversal
  for (const forbiddenSlug of ["board-private", "program-mothers", "merchants", "#group-bakers", "../etc/passwd", "group-a"]) {
    await assert.rejects(
      () => api.getGroupMessages(forbiddenSlug),
      (err) => err.code === "INVALID_GROUP_SLUG",
    );
    await assert.rejects(
      () => api.archiveCommunityGroup(forbiddenSlug, "reason"),
      (err) => err.code === "INVALID_GROUP_SLUG",
    );
  }

  // 4. Governance Phone Signing Queue (gsq_<24lowerhex>)
  const validGsq = "gsq_0123456789abcdef01234567";
  assert.equal(sandbox.KijijiApi.assertGovernanceSignRequestId(validGsq), validGsq);
  for (const badGsq of ["srq_0123456789abcdef01234567", "mcl_0123456789abcdef01234567", "gsq_short", "../gsq"]) {
    assert.throws(
      () => sandbox.KijijiApi.assertGovernanceSignRequestId(badGsq),
      (err) => err.code === "INVALID_GOV_SIGN_REQUEST_ID",
    );
  }

  await api.createGovernanceSignRequest({
    kind: 1,
    tags: [["-"], ["h", "announcements"], ["t", "announcement"]],
    content: "Town hall Friday",
    summary_label: "Announcement: Town hall Friday",
    pin_after_publish: true,
    unknown_field: "stripped",
  });
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, "/api/v1/admin/governance/sign-requests");
  assert.deepEqual(JSON.parse(captured.at(-1).body), {
    kind: 1,
    tags: [["-"], ["h", "announcements"], ["t", "announcement"]],
    content: "Town hall Friday",
    summary_label: "Announcement: Town hall Friday",
    pin_after_publish: true,
  });

  // kind:30078 MUST force pin_after_publish = false even if caller passes true (ADR-0006 §15.1 #3)
  await api.createGovernanceSignRequest({
    kind: 30078,
    tags: [["-"], ["d", `kijiji/group/${validSlug}/${"aa".repeat(32)}`]],
    content: "{}",
    summary_label: "Group: Bakers",
    pin_after_publish: true,
  });
  assert.equal(JSON.parse(captured.at(-1).body).pin_after_publish, false);

  await assert.rejects(
    () =>
      api.createGovernanceSignRequest({
        kind: 30004,
        tags: [["-"]],
        content: "wrong kind",
        summary_label: "Course",
      }),
    (err) => err.code === "INVALID_GOVERNANCE_KIND",
  );

  await api.getPendingGovernanceSignRequests();
  assert.equal(captured.at(-1).method, "GET");
  assert.equal(captured.at(-1).url, "/api/v1/admin/governance/sign-requests/pending");

  await api.cancelGovernanceSignRequest(validGsq);
  assert.equal(captured.at(-1).method, "DELETE");
  assert.equal(captured.at(-1).url, `/api/v1/admin/governance/sign-requests/${validGsq}`);

  await assert.rejects(
    () => api.cancelGovernanceSignRequest("srq_0123456789abcdef01234567"),
    (err) => err.code === "INVALID_GOV_SIGN_REQUEST_ID",
  );

  // 5. Profile media upload under NIP-07 computes NIP-98 payload SHA-256 over exact binary bytes
  sandbox.nostr = {
    async signEvent(ev) {
      return { ...ev, pubkey: "11".repeat(32), id: "22".repeat(32), sig: "33".repeat(64) };
    },
  };
  await api.loginWithNip07();
  await api.uploadProfileMedia(validJpegFile);
  const nipMediaCall = captured.at(-1);
  assert.ok(nipMediaCall.headers.Authorization.startsWith("Nostr "));
  const nip98Ev = JSON.parse(Buffer.from(nipMediaCall.headers.Authorization.slice(6), "base64").toString("utf8"));
  assert.deepEqual(nip98Ev.tags[0], ["u", "https://relay.example.community/api/v1/admin/profile/media-upload"]);
  assert.deepEqual(nip98Ev.tags[1], ["method", "POST"]);
  assert.deepEqual(nip98Ev.tags[2], ["payload", expectedMediaSha]);
});

test("ADR-0006 §15.2: Market categories (1..=20) validation, Zero-GPS/HTML/reserved-keyword guards & Slice 3 normalizers", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");

  // 1. Canonical 12 default market categories
  assert.equal(N.DEFAULT_MARKET_CATEGORIES.length, 12);
  assert.equal(N.DEFAULT_MARKET_CATEGORIES[0], "Food & Groceries");
  assert.equal(N.DEFAULT_MARKET_CATEGORIES[11], "Other");
  assert.equal(N.validateMarketCategories(Array.from(N.DEFAULT_MARKET_CATEGORIES)).ok, true);

  // 2. Enforce 1..=20 count bounds
  assert.equal(N.validateMarketCategories([]).ok, false);
  const twenty = Array.from({ length: 20 }, (_, i) => `Category ${i + 1}`);
  assert.equal(N.validateMarketCategories(twenty).ok, true);
  assert.equal(N.validateMarketCategories(twenty.concat(["Category 21"])).ok, false);

  // 3. Enforce 2..=32 char bounds, uniqueness (case-insensitive), plain text, Zero-GPS & reserved keywords
  assert.equal(N.validateMarketCategories(["A"]).ok, false, "1-char category must be rejected");
  assert.equal(N.validateMarketCategories(["x".repeat(33)]).ok, false, "33-char category must be rejected");
  assert.equal(N.validateMarketCategories(["Bakery", "bakery"]).ok, false, "Case-insensitive duplicates rejected");
  assert.equal(N.validateMarketCategories(["<b>Goods</b>"]).ok, false, "HTML rejected");
  assert.equal(N.validateMarketCategories(["Official Goods"]).ok, false, "Reserved keyword 'official' rejected");
  assert.equal(N.validateMarketCategories(["Verified Shops"]).ok, false, "Reserved keyword 'verified' rejected");
  assert.equal(N.validateMarketCategories(["Steward Picks"]).ok, false, "Reserved keyword 'steward' rejected");
  assert.equal(N.validateMarketCategories(["Admin Specials"]).ok, false, "Reserved keyword 'admin' rejected");
  assert.equal(N.validateMarketCategories(["Moderator Choice"]).ok, false, "Reserved keyword 'moderator' rejected");
  assert.equal(N.validateMarketCategories(["-1.1475, 36.9605"]).ok, false, "GPS coordinate pair rejected");
  assert.equal(N.validateMarketCategories(["geo:1.23,4.56"]).ok, false, "geo: URI rejected");
  assert.equal(N.validateMarketCategories(["Good\u202ECrafts"]).ok, false, "BiDi override rejected");

  // 4. Profile normalizer strips untrusted external avatar/banner URLs fail-closed
  const blossomSha = "ef".repeat(32);
  const goodBlossom = `https://media.example/blossom/${blossomSha}`;
  const prof = N.normalizeCommunityProfile({
    display_name: "Kimbo Village",
    avatar_image_url: goodBlossom,
    banner_image_url: "https://tracker.evil/banner.png",
    market_categories: ["Produce", "Tools"],
    tourist_can_post_general: true,
    pinned_announcement_ids: ["aa".repeat(32), "not-hex"],
  });
  assert.equal(prof.display_name, "Kimbo Village");
  assert.equal(prof.avatar_image_url, goodBlossom);
  assert.equal(prof.banner_image_url, null);
  assert.deepEqual(Array.from(prof.pinned_announcement_ids), ["aa".repeat(32)]);

  // 5. Townsquare & Chats normalizers
  const ts = N.normalizeAdminTownsquare({
    tourist_can_post_general: false,
    pinned_announcement_ids: ["11".repeat(32)],
    announcements: [{ event_id: "11".repeat(32), pubkey: "aa".repeat(32), created_at: 1735200000, content: "Hello", is_pinned: true }],
    reported_posts: [{ event_id: "22".repeat(32), kind: 1, pubkey: "bb".repeat(32), created_at: 1735200001, channel_scope: "general", content_preview: "Spam", report_count: 3, categories: ["spam", "scam"], latest_report_at_unix: 1735200100 }],
    recent_posts: [{ event_id: "22".repeat(32), kind: 30402, pubkey: "bb".repeat(32), created_at: 1735200001, channel_scope: "general", content_preview: "Mangoes", report_count: 3 }],
    pending_sign_requests: [{ req_id: "gsq_0123456789abcdef01234567", kind: 1, target_slug: "announcements", summary_label: "Ann", tags: [["-"]], content: "Hi", pin_after_publish: true, created_at_unix: 1735200000, expires_at_unix: 1735200600 }],
  });
  assert.equal(ts.announcements[0].is_pinned, true);
  assert.equal(ts.reported_posts[0].report_count, 3);
  assert.equal(ts.pending_sign_requests[0].pin_after_publish, true);

  const chats = N.normalizeAdminChats({
    official_channels: [{ slug: "board-private", label: "Board Private", allowed_summary: "Owner & Board", message_count: 4 }],
    community_groups: [{ slug: "group-solar-0123456789abcdef0123", name: "Solar Co-op", description: "Panels", access_mode: "invite_only", creator_pubkey: "cc".repeat(32), member_count: 7, message_count: 19, is_archived: false }],
    pending_sign_requests: [{ req_id: "gsq_fedcba9876543210fedcba98", kind: 30078, target_slug: "group-solar-0123456789abcdef0123", summary_label: "Group: Solar Co-op", pin_after_publish: true }],
  });
  assert.equal(chats.official_channels[0].slug, "board-private");
  assert.equal(chats.community_groups[0].access_mode, "invite_only");
  assert.equal(chats.pending_sign_requests[0].pin_after_publish, false, "kind:30078 sign request must always normalize pin_after_publish to false");
});

test("ADR-0006 §15.3 & §15.4: Announcement kind:1 & Official Group kind:30078 builders match relay validators byte-for-byte", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");

  // 1. Pure-JS SHA-256 & creator_slug_tag parity with Rust `community_group_creator_slug_tag`
  const stewardPk = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
  const expectedTag = crypto
    .createHash("sha256")
    .update(`kijiji:group-owner:v1:${stewardPk}`)
    .digest("hex")
    .slice(0, 20);
  assert.equal(N.computeCreatorSlugTag(stewardPk), expectedTag);
  assert.equal(N.computeCreatorSlugTag(stewardPk).length, 20);

  // 2. Announcement kind:1 draft builder
  const annDraft = N.buildAnnouncementEventDraft({
    content: "Community market opens Saturday at 08:00!",
    pin: true,
    createdAt: 1735200500,
  });
  assert.equal(annDraft.event.kind, 1);
  assert.equal(annDraft.event.created_at, 1735200500);
  assert.equal(annDraft.pin_after_publish, true);
  assert.deepEqual(
    Array.from(annDraft.event.tags, (t) => Array.from(t)),
    [
      ["-"],
      ["h", "announcements"],
      ["t", "announcement"],
    ],
  );
  assert.ok(annDraft.summary_label.startsWith("Announcement: "));

  // Rejects empty, > 4096 bytes, HTML, GPS, BiDi
  assert.throws(() => N.buildAnnouncementEventDraft({ content: "   " }), /cannot be empty/i);
  assert.throws(() => N.buildAnnouncementEventDraft({ content: "a".repeat(4097) }), /4,096 bytes/i);
  assert.throws(() => N.buildAnnouncementEventDraft({ content: "<script>alert(1)</script>" }), /Raw HTML/i);
  assert.throws(() => N.buildAnnouncementEventDraft({ content: "Meet at -1.1475, 36.9605" }), /GPS/i);
  assert.throws(() => N.buildAnnouncementEventDraft({ content: "Bad \u202E text" }), /BiDi/i);

  // 3. Official Group kind:30078 draft builder matching `validate_incoming_community_group_event_30078`
  const groupDraft = N.buildOfficialGroupEventDraft({
    name: "Farmers Market Growers",
    description: "Weekly fresh produce coordination",
    accessMode: "open",
    creatorPubkey: stewardPk,
    createdAt: 1735200600,
  });
  assert.equal(groupDraft.event.kind, 30078);
  assert.equal(groupDraft.pin_after_publish, false);
  const expectedSlug = `group-farmers-mar-${expectedTag}`;
  assert.equal(groupDraft.slug, expectedSlug);
  assert.equal(N.isValidMemberGroupSlug(groupDraft.slug), true);
  assert.ok(groupDraft.slug.length >= 8 && groupDraft.slug.length <= 38);

  const gTags = Array.from(groupDraft.event.tags, (t) => Array.from(t));
  assert.deepEqual(gTags, [
    ["-"],
    ["d", `kijiji/group/${expectedSlug}/${stewardPk}`],
  ]);
  assert.equal(gTags.some((t) => t[0] === "h"), false, "kind:30078 must have zero h-tags");
  assert.equal(gTags.some((t) => t[0].toLowerCase() === "expiration"), false, "kind:30078 must have zero expiration tags");

  const gPayload = JSON.parse(groupDraft.event.content);
  assert.deepEqual(gPayload, {
    slug: expectedSlug,
    name: "Farmers Market Growers",
    description: "Weekly fresh produce coordination",
    access_mode: "open_community",
    archived: false,
    creator_pubkey: stewardPk,
    member_pubkeys: [stewardPk],
    updated_at_unix: 1735200600,
  });

  // Invite-only mode works cleanly and invalid modes/HTML/GPS fail closed
  const inviteDraft = N.buildOfficialGroupEventDraft({
    name: "Solar Techs",
    slugPrefix: "solar",
    description: "Off-grid maintenance",
    accessMode: "invite_only",
    creatorPubkey: stewardPk,
    createdAt: 1735200601,
  });
  assert.equal(inviteDraft.slug, `group-solar-${expectedTag}`);
  assert.equal(JSON.parse(inviteDraft.event.content).access_mode, "invite_only");

  // CR-SH-M1: Multiline descriptions collapse CRLF / LF runs into single spaces (parity with single-line <= 280 invariant)
  const multilineDraft = N.buildOfficialGroupEventDraft({
    name: "Market Bakers",
    slugPrefix: "bakers",
    description: "Line one\r\nLine two\n\nLine three  ",
    accessMode: "open_community",
    creatorPubkey: stewardPk,
    createdAt: 1735200602,
  });
  assert.equal(JSON.parse(multilineDraft.event.content).description, "Line one Line two Line three");
  assert.throws(
    () =>
      N.buildOfficialGroupEventDraft({
        name: "Too Long Desc",
        description: "a".repeat(281),
        accessMode: "open_community",
        creatorPubkey: stewardPk,
      }),
    /280 characters/i,
  );

  // CR-SH-L2: Governance pending sign request tab isolation (Townsquare=kind:1 ONLY, Chats=kind:30078 ONLY)
  const mixedPending = [
    { req_id: "gsq_111111111111111111111111", kind: 1, summary_label: "Announcement: Hello" },
    { req_id: "gsq_222222222222222222222222", kind: 30078, summary_label: "Group: Bakers" },
    { req_id: "gsq_333333333333333333333333", kind: 1, summary_label: "Announcement: Market" },
  ];
  assert.deepEqual(
    Array.from(N.filterGovernanceSignRequestsForTab(mixedPending, "townsquare"), (r) => r.req_id),
    ["gsq_111111111111111111111111", "gsq_333333333333333333333333"],
  );
  assert.deepEqual(
    Array.from(N.filterGovernanceSignRequestsForTab(mixedPending, "chats"), (r) => r.req_id),
    ["gsq_222222222222222222222222"],
  );
  assert.deepEqual(Array.from(N.filterGovernanceSignRequestsForTab(mixedPending, "profile")), []);

  assert.throws(
    () => N.buildOfficialGroupEventDraft({ name: "Bad Mode", accessMode: "private_e2ee", creatorPubkey: stewardPk }),
    /open_community/i,
  );
  assert.throws(
    () => N.buildOfficialGroupEventDraft({ name: "<img src=x>", accessMode: "open", creatorPubkey: stewardPk }),
    /HTML/i,
  );
  assert.throws(
    () => N.buildOfficialGroupEventDraft({ name: "GPS Group", description: "At -1.1475, 36.9605", accessMode: "open", creatorPubkey: stewardPk }),
    /GPS/i,
  );

  // Member group slug validator rejects reserved official channels & malformed slugs
  for (const badSlug of ["board-private", "program-mothers", "merchants", "general", "classroom-btc", "group-a", "group-a--b", "group-abc-", "group-" + "a".repeat(33)]) {
    assert.equal(N.isValidMemberGroupSlug(badSlug), false, `Expected isValidMemberGroupSlug to reject ${badSlug}`);
  }
});

test("ADR-0006 §15.6: Slice 3 sidebar wiring, RBAC capabilities & volatile cache wipe parity", () => {
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");

  // 1. Profile, Townsquare, and Chats flipped to planned: false; workshop/ai/mcp/settings remain planned: true
  assert.match(appJs, /\{[^{}]*id:\s*"profile"[^{}]*planned:\s*false[^{}]*\}/);
  assert.match(appJs, /\{[^{}]*id:\s*"townsquare"[^{}]*badge:\s*pendingReportedPostsCount[^{}]*planned:\s*false[^{}]*\}/);
  assert.match(appJs, /\{[^{}]*id:\s*"chats"[^{}]*planned:\s*false[^{}]*\}/);
  assert.match(appJs, /\{[^{}]*id:\s*"workshop"[^{}]*planned:\s*true[^{}]*\}/);
  assert.match(appJs, /\{[^{}]*id:\s*"ai"[^{}]*planned:\s*true[^{}]*\}/);
  assert.match(appJs, /\{[^{}]*id:\s*"mcp"[^{}]*planned:\s*true[^{}]*\}/);
  assert.match(appJs, /\{[^{}]*id:\s*"settings"[^{}]*planned:\s*true[^{}]*\}/);

  // 2. All 8 new AdminCapabilities wired in getPermissions()
  for (const cap of [
    "profile_read",
    "profile_write",
    "townsquare_read",
    "townsquare_moderate",
    "townsquare_announcements",
    "chats_read",
    "chats_moderate",
    "chats_manage",
  ]) {
    assert.ok(appJs.includes(`caps.${cap}`), `Expected getPermissions() to read capability caps.${cap}`);
  }

  // 3. Volatile Slice 3 caches wiped inside clearDashboardVolatileData()
  const wipeMatch = appJs.match(/function clearDashboardVolatileData\(\)\s*\{([\s\S]*?)\n    \}/);
  assert.ok(wipeMatch, "Expected clearDashboardVolatileData() in js/app.js");
  const wipeBody = wipeMatch[1];
  for (const mustClear of [
    "stopGovSignPollTimers()",
    "state.avatarDataUrlCache.clear()",
    "state.communityProfile = null",
    "state.profileDraft = null",
    "state.profileMediaCache.clear()",
    "state.profileMediaInFlight.clear()",
    "state.profileMediaFailed.clear()",
    "state.townsquareReportedPosts = []",
    "state.chatsInspectMessages = []",
    "state.pendingGovernanceSignRequests = []",
  ]) {
    assert.ok(wipeBody.includes(mustClear), `Expected clearDashboardVolatileData() to execute "${mustClear}"`);
  }

  // 4. SEC-H-01 / CR-SH-B1 regression: Home inbox/shortcut helpers appear ONLY inside renderHomeTab (never Classroom)
  const homeStart = appJs.indexOf("function renderHomeTab(perms)");
  const mapStart = appJs.indexOf("function renderMapTab(perms)");
  assert.ok(homeStart > 0 && mapStart > homeStart, "Expected renderHomeTab before renderMapTab in js/app.js");
  for (const helperRe of [/\baddHomeShortcut\s*\(/g, /\baddInboxRow\s*\(/g]) {
    const matches = [...appJs.matchAll(helperRe)];
    assert.ok(matches.length >= 3, `Expected ${helperRe.source} calls inside renderHomeTab`);
    for (const m of matches) {
      assert.ok(
        m.index > homeStart && m.index < mapStart,
        `Forbidden ${helperRe.source} call outside renderHomeTab at char offset ${m.index} (SEC-H-01 / CR-SH-B1)`,
      );
    }
  }

  // 5. CR-SH-L2 & CR-SH-L3 regression: tab-filtered governance sign strip & no duplicate '#' on official channels
  assert.ok(
    appJs.includes('renderGovernancePendingStrip("townsquare")'),
    "Expected Townsquare tab to render only kind:1 governance pending requests",
  );
  assert.ok(
    appJs.includes('renderGovernancePendingStrip("chats")'),
    "Expected Chats tab to render only kind:30078 governance pending requests",
  );
  assert.ok(
    appJs.includes("showSecondaryLabel"),
    "Expected Official Role Channels renderer to deduplicate '#slug' vs ch.label (CR-SH-L3)",
  );
});

// ==================== SPRINT I-1B: OPERATIONS DESK, 2× TIMER FIX, AVATARS & MERCHANTS (ADR-0006 §16) ====================

test("ADR-0006 §16.4: Self-hosted Public Sans variable WOFF2 (wOF2 magic bytes), SIL OFL-1.1 license & @font-face", () => {
  const fontPath = path.join(ADMIN_WEB_DIR, "fonts", "public-sans-latin-var.woff2");
  const licensePath = path.join(ADMIN_WEB_DIR, "fonts", "LICENSE-Public-Sans.txt");
  const tokensCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "tokens.css"), "utf8");

  assert.ok(fs.existsSync(fontPath), "Expected apps/admin_web/fonts/public-sans-latin-var.woff2");
  const fontBytes = fs.readFileSync(fontPath);
  assert.ok(fontBytes.length > 10000, "Expected non-trivial Public Sans variable WOFF2 font payload");
  // Strict WOFF2 signature: 'wOF2' = 0x77 0x4F 0x46 0x32
  assert.equal(fontBytes[0], 0x77);
  assert.equal(fontBytes[1], 0x4f);
  assert.equal(fontBytes[2], 0x46);
  assert.equal(fontBytes[3], 0x32);

  assert.ok(fs.existsSync(licensePath), "Expected apps/admin_web/fonts/LICENSE-Public-Sans.txt");
  const licenseText = fs.readFileSync(licensePath, "utf8");
  assert.ok(licenseText.includes("SIL OPEN FONT LICENSE Version 1.1"));
  assert.equal(licenseText.includes("\r\n"), false, "LICENSE-Public-Sans.txt must use strict LF line endings");

  assert.match(
    tokensCss,
    /@font-face\s*\{[\s\S]*font-family:\s*'Public Sans'[\s\S]*font-weight:\s*100\s+900[\s\S]*font-display:\s*swap[\s\S]*url\('\.\.\/fonts\/public-sans-latin-var\.woff2'\)\s*format\('woff2'\)/,
  );
  assert.ok(tokensCss.includes("'Public Sans'"));
});

test("ADR-0006 §16.4: Multi-401 single-fire onSessionExpired guard across all 3 api.js 401 paths", async () => {
  let expiredCalls = 0;
  let lastExpiredReason = null;
  let return401 = false;

  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    addEventListener() {},
    FileReader: class MockFileReader {},
    async fetch(url) {
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "adm_multi401_token",
              csrf_token: "csrf_multi401_token",
              expires_at_unix: 1900000000,
            });
          },
        };
      }
      if (return401) {
        return {
          ok: false,
          status: 401,
          headers: { get: () => "application/json" },
          async text() {
            return JSON.stringify({ code: "SESSION_EXPIRED", error: "Session expired" });
          },
        };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        async text() {
          return JSON.stringify({ ok: true });
        },
      };
    },
  });

  const api = sandbox.KijijiApi.createAdminApi({
    onSessionExpired(reason) {
      expiredCalls += 1;
      lastExpiredReason = reason;
    },
  });

  // 1. Concurrent 401s on standard JSON requests trigger onSessionExpired EXACTLY ONCE
  await api.pollQrChallenge("ch_1", "sec_1");
  assert.equal(api.isAuthenticated(), true);
  return401 = true;

  const jsonResults = await Promise.allSettled([
    api.getMe(),
    api.getMembers(),
    api.getMapConfig(),
    api.getMerchants(),
    api.getAuditLog(),
  ]);
  assert.ok(jsonResults.every((r) => r.status === "rejected" && r.reason.status === 401));
  assert.equal(expiredCalls, 1, "5 concurrent 401 JSON calls must invoke onSessionExpired exactly once");
  assert.equal(lastExpiredReason, "Session expired");
  assert.equal(api.isAuthenticated(), false);

  // 2. Subsequent 401 while already signed out must NOT trigger onSessionExpired again
  await assert.rejects(() => api.getMe(), (err) => err.status === 401);
  assert.equal(expiredCalls, 1, "401 while unauthenticated must not re-fire onSessionExpired");

  // 3. Re-authenticate and hit ALL 3 401 paths concurrently (JSON + binary upload + avatar blob fetch)
  return401 = false;
  await api.pollQrChallenge("ch_2", "sec_2");
  assert.equal(api.isAuthenticated(), true);
  return401 = true;

  const validJpegFile = {
    type: "image/jpeg",
    size: 4,
    async arrayBuffer() {
      return Uint8Array.from([0xff, 0xd8, 0xff, 0xd9]).buffer;
    },
  };
  const validPubkey = "ab".repeat(32);

  const mixedResults = await Promise.allSettled([
    api.getMe(),
    api.uploadClassroomCover(validJpegFile),
    api.fetchAdminAvatarDataUrl(validPubkey),
  ]);
  assert.ok(mixedResults.every((r) => r.status === "rejected" && r.reason.status === 401));
  assert.equal(expiredCalls, 2, "Concurrent 401s across JSON, upload, and avatar fetch must fire onSessionExpired once");
});

test("ADR-0006 §16.4: Wall-clock QR countdown timer & monotonic qrRequestSeq prevent 2× speed", () => {
  const sandbox = loadScriptInSandbox("js/app.js");
  const N = sandbox.KijijiAdminNormalizers;

  const baseNow = 1_750_000_000_000;
  assert.equal(N.computeWallClockSecondsLeft(baseNow + 90_000, baseNow), 90);
  assert.equal(N.computeWallClockSecondsLeft(baseNow + 45_200, baseNow), 46);
  assert.equal(N.computeWallClockSecondsLeft(baseNow + 100, baseNow), 1);
  assert.equal(N.computeWallClockSecondsLeft(baseNow, baseNow), 0);
  assert.equal(N.computeWallClockSecondsLeft(baseNow - 5_000, baseNow), 0);
  assert.equal(N.computeWallClockSecondsLeft(NaN, baseNow), 0);

  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");
  assert.equal(appJs.includes("qrSecondsLeft -= 1"), false, "Mutable qrSecondsLeft -= 1 must be removed");
  assert.ok(appJs.includes("state.qrRequestSeq += 1"), "stopQrTimers() must increment monotonic qrRequestSeq");
  assert.ok(
    appJs.includes('if (seq !== state.qrRequestSeq || state.view !== "login")'),
    "startQrChallenge() must abort stale responses after await",
  );
  assert.ok(
    appJs.includes("computeWallClockSecondsLeft(deadlineMs, Date.now())"),
    "qrTickTimer must compute remaining seconds strictly from wall-clock deadlineMs",
  );
  assert.ok(
    appJs.includes('if (activeSeq !== state.qrRequestSeq || state.view !== "login" || !state.qrChallenge)'),
    "qrTickTimer must check activeSeq & state.view !== 'login'",
  );
  assert.ok(
    appJs.includes("disabled: state.qrLoading"),
    "Refresh QR button must be disabled while state.qrLoading === true",
  );
});

test("ADR-0006 §16.1–§16.2: fetchAdminAvatarDataUrl & volatile RAM avatar cache (dedup, 256 cap, wipe)", async () => {
  const validPubkey = "1a2b3c4d".repeat(8);
  const pngBytes = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const expectedDataUrl = "data:image/png;base64," + Buffer.from(pngBytes).toString("base64");
  const captured = [];

  class MockFileReader {
    readAsDataURL(blob) {
      Promise.resolve().then(async () => {
        const ab = typeof blob.arrayBuffer === "function" ? await blob.arrayBuffer() : new ArrayBuffer(0);
        const b64 = Buffer.from(new Uint8Array(ab)).toString("base64");
        this.result = `data:${blob.type};base64,${b64}`;
        if (typeof this.onload === "function") this.onload();
      });
    }
  }

  let overrideMime = "image/png";
  let overrideSize = pngBytes.byteLength;
  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    addEventListener() {},
    FileReader: MockFileReader,
    async fetch(url, opts) {
      captured.push({ url, opts });
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({ status: "approved", session_token: "adm_av_tok", csrf_token: "csrf_av" });
          },
        };
      }
      if (url === "/api/v1/admin/auth/challenge") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({ challenge_id: "ch_nip07_av", nonce: "nonce_nip07_av" });
          },
        };
      }
      if (url === "/api/v1/admin/auth/login") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              session_token: "adm_nip07_av_tok",
              csrf_token: "csrf_nip07_av",
              auth_method: "nip07",
            });
          },
        };
      }
      if (url === "/api/v1/admin/me") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({ pubkey: validPubkey, roles: ["owner"] });
          },
        };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: (k) => (k.toLowerCase() === "content-type" ? overrideMime : null) },
        async blob() {
          return {
            type: overrideMime,
            size: overrideSize,
            async arrayBuffer() {
              return pngBytes.buffer.slice(pngBytes.byteOffset, pngBytes.byteOffset + pngBytes.byteLength);
            },
          };
        },
      };
    },
  });

  const api = sandbox.KijijiApi.createAdminApi();
  await api.pollQrChallenge("c1", "s1");

  // 1. Valid QR Bearer fetch
  const dataUrl = await api.fetchAdminAvatarDataUrl(validPubkey);
  assert.equal(dataUrl, expectedDataUrl);
  assert.equal(dataUrl.startsWith("blob:"), false);
  const qrCall = captured.at(-1);
  assert.equal(qrCall.url, "/api/v1/admin/avatars/" + validPubkey);
  assert.equal(qrCall.opts.headers.Authorization, "Bearer adm_av_tok");

  // 2. Rejects invalid/uppercase/traversal pubkeys BEFORE calling fetch
  const countBeforeBad = captured.length;
  for (const bad of ["", "short", validPubkey.toUpperCase(), "../etc/passwd", "zz".repeat(32)]) {
    await assert.rejects(() => api.fetchAdminAvatarDataUrl(bad), (err) => err.code === "INVALID_HEX64");
  }
  assert.equal(captured.length, countBeforeBad, "Invalid pubkeys must fail closed before fetch");

  // 3. Rejects SVG MIME & > 2 MiB fail-closed
  overrideMime = "image/svg+xml";
  await assert.rejects(() => api.fetchAdminAvatarDataUrl(validPubkey), (err) => err.code === "INVALID_COVER_MIME");
  overrideMime = "image/png";
  overrideSize = 2 * 1024 * 1024 + 1;
  await assert.rejects(() => api.fetchAdminAvatarDataUrl(validPubkey), (err) => err.code === "COVER_TOO_LARGE");
  overrideSize = pngBytes.byteLength;

  // 4. NIP-07 session reuses RAM Bearer token (zero NIP-07 signing popup spam while scrolling avatars)
  let nip07SignCalls = 0;
  sandbox.nostr = {
    async signEvent(ev) {
      nip07SignCalls += 1;
      return { ...ev, pubkey: validPubkey, id: "44".repeat(32), sig: "55".repeat(64) };
    },
  };
  await api.loginWithNip07();
  const signCallsAfterLogin = nip07SignCalls;
  const nipSessionAvatar = await api.fetchAdminAvatarDataUrl(validPubkey);
  assert.equal(nipSessionAvatar, expectedDataUrl);
  assert.equal(nip07SignCalls, signCallsAfterLogin, "Avatar GET must use RAM Bearer token without NIP-07 popup spam");
  assert.equal(captured.at(-1).opts.headers.Authorization, "Bearer adm_nip07_av_tok");

  // 4b. When no Bearer session token is active, NIP-07 fallback signs a NIP-98 GET header
  await api.logout();
  const nipFallbackAvatar = await api.fetchAdminAvatarDataUrl(validPubkey);
  assert.equal(nipFallbackAvatar, expectedDataUrl);
  const nipCall = captured.at(-1);
  assert.ok(nipCall.opts.headers.Authorization.startsWith("Nostr "));
  const nip98Ev = JSON.parse(Buffer.from(nipCall.opts.headers.Authorization.slice(6), "base64").toString("utf8"));
  assert.deepEqual(nip98Ev.tags[0], ["u", "https://relay.example.community/api/v1/admin/avatars/" + validPubkey]);
  assert.deepEqual(nip98Ev.tags[1], ["method", "GET"]);

  // 5. Volatile RAM avatar cache: dedup, cap eviction, hash rotation & session wipe
  const appSandbox = loadScriptInSandbox("js/app.js");
  const N = appSandbox.KijijiAdminNormalizers;
  assert.equal(N.AVATAR_CACHE_MAX_ENTRIES, 256);

  let fetchCalls = 0;
  let resolveSlowFetch = null;
  const cache = N.createVolatileAvatarCache((pk) => {
    fetchCalls += 1;
    if (pk === "ee".repeat(32)) {
      return new Promise((res) => {
        resolveSlowFetch = () => res(expectedDataUrl);
      });
    }
    return Promise.resolve(expectedDataUrl);
  }, 3);

  const pkA = "aa".repeat(32);
  const pkB = "bb".repeat(32);
  const pkC = "cc".repeat(32);
  const pkD = "dd".repeat(32);
  const sha1 = "11".repeat(32);
  const sha2 = "22".repeat(32);

  // Concurrent dedup
  const [r1, r2] = await Promise.all([cache.ensure(pkA, sha1), cache.ensure(pkA, sha1)]);
  assert.equal(r1, expectedDataUrl);
  assert.equal(r2, expectedDataUrl);
  assert.equal(fetchCalls, 1, "Concurrent requests for same (pubkey, sha) must deduplicate");
  assert.equal(cache.getCached(pkA, sha1), expectedDataUrl);

  // Hash rotation refetches
  await cache.ensure(pkA, sha2);
  assert.equal(fetchCalls, 2);

  // Eviction cap (maxEntries = 3)
  await cache.ensure(pkB, sha1);
  await cache.ensure(pkC, sha1);
  assert.equal(cache.size(), 3);
  await cache.ensure(pkD, sha1);
  assert.equal(cache.size(), 3, "Avatar cache must never exceed configured cap");

  // Clear wipes RAM AND drops stale in-flight fetches from earlier epoch
  const stalePromise = cache.ensure("ee".repeat(32), sha1);
  await Promise.resolve();
  cache.clear();
  assert.equal(cache.size(), 0);
  assert.equal(typeof resolveSlowFetch, "function");
  resolveSlowFetch();
  const staleRes = await stalePromise;
  assert.equal(staleRes, null, "In-flight avatar fetch from cleared epoch must be ignored");
  assert.equal(cache.size(), 0);
});

test("ADR-0006 §16.1–§16.2: IdentityLockup 6 AAA monograms (>= 7:1 WCAG), .sas-box/.nav-tab-badge contrast & 7 kind:0 normalizers", () => {
  const sandbox = loadScriptInSandbox("js/app.js");
  const N = sandbox.KijijiAdminNormalizers;

  // WCAG 2.1 exact relative luminance & contrast ratio calculator
  function hexToLuminance(hex) {
    const clean = hex.replace("#", "");
    const rgb = [0, 2, 4].map((i) => {
      const srgb = parseInt(clean.slice(i, i + 2), 16) / 255;
      return srgb <= 0.03928 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
  }
  function contrastRatio(hex1, hex2) {
    const l1 = hexToLuminance(hex1);
    const l2 = hexToLuminance(hex2);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }

  // 1. All 6 Kijiji earth-tone monogram palettes meet WCAG AAA (>= 7.0:1)
  assert.equal(N.AVATAR_MONOGRAM_PALETTES.length, 6);
  for (const pal of N.AVATAR_MONOGRAM_PALETTES) {
    const ratio = contrastRatio(pal.bg, pal.ink);
    assert.ok(
      ratio >= 7.0,
      `Avatar palette "${pal.id}" (${pal.ink} on ${pal.bg}) contrast ${ratio.toFixed(2)}:1 must be >= 7.0:1 AAA`,
    );
  }

  // Deterministic hashing covers all 6 tones
  const seenTones = new Set();
  for (let i = 0; i < 64; i += 1) {
    const pk = i.toString(16).padStart(2, "0").repeat(32);
    const p1 = N.pickAvatarMonogramPalette(pk);
    const p2 = N.pickAvatarMonogramPalette(pk);
    assert.equal(p1.id, p2.id);
    seenTones.add(p1.id);
  }
  assert.equal(seenTones.size, 6, "Monogram hash must distribute across all 6 Kijiji earth tones");

  // 2. WCAG AAA verification on .sas-box & .nav-tab-badge (#1E1512 on #F9C53D >= 11:1)
  const espressoOnGold = contrastRatio("#1E1512", "#F9C53D");
  assert.ok(espressoOnGold >= 11.0, `Expected #1E1512 on #F9C53D >= 11:1, got ${espressoOnGold.toFixed(2)}:1`);
  const adminCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "admin.css"), "utf8");
  assert.match(adminCss, /\.sas-box\s*\{[^}]*background-color:\s*var\(--kijiji-sun-gold\)[^}]*color:\s*var\(--kijiji-espresso\)/);
  assert.match(adminCss, /\.nav-tab-badge\s*\{[^}]*background-color:\s*var\(--kijiji-sun-gold\)[^}]*color:\s*var\(--kijiji-espresso\)/);
  assert.match(adminCss, /\.sidebar-nav-badge\s*\{[^}]*background-color:\s*var\(--kijiji-sun-gold\)[^}]*color:\s*var\(--kijiji-espresso\)/);

  // 3. Display name fallback order: display_name -> @handle -> "Community Member"
  assert.equal(N.resolveIdentityDisplayName({ displayName: "Amina K.", handle: "amina" }), "Amina K.");
  assert.equal(N.resolveIdentityDisplayName({ displayName: null, handle: "amina" }), "@amina");
  assert.equal(N.resolveIdentityDisplayName({ displayName: "", handle: "" }), "Community Member");

  // 4. All 7 ADR-0006 §16.1 kind:0 enriched normalizers preserve valid fields & null out absent/invalid ones
  const sha = "9a".repeat(32);
  const pk = "bc".repeat(32);
  const me = N.normalizeAdminMe({
    pubkey: pk,
    roles: ["owner"],
    display_name: "Steward Juma",
    primary_handle: "juma",
    nip05: "juma@community.example",
    avatar_sha256: sha,
  });
  assert.equal(me.display_name, "Steward Juma");
  assert.equal(me.primary_handle, "juma");
  assert.equal(me.nip05, "juma@community.example");
  assert.equal(me.avatar_sha256, sha);
  assert.equal(N.normalizeAdminMe({ pubkey: pk, avatar_sha256: "not-hex" }).avatar_sha256, null);

  const mem = N.normalizeMember({
    pubkey: pk,
    roles: ["neighbor"],
    display_name: "Grace W.",
    nip05: "grace@example.org",
    avatar_sha256: sha,
  });
  assert.equal(mem.display_name, "Grace W.");
  assert.equal(mem.nip05, "grace@example.org");
  assert.equal(mem.avatar_sha256, sha);

  const merch = N.normalizeVerifiedMerchant({
    shop_pubkey: pk,
    shop_name: "Asha Bakery",
    display_name: "Mama Asha",
    primary_handle: "asha",
    nip05: "asha@example.org",
    avatar_sha256: sha,
  });
  assert.equal(merch.display_name, "Mama Asha");
  assert.equal(merch.primary_handle, "asha");
  assert.equal(merch.avatar_sha256, sha);

  const claim = N.normalizeMerchantClaim({
    claim_id: "clm_1",
    claimant_pubkey: pk,
    claimant_display_name: "Samuel N.",
    claimant_nip05: "sam@example.org",
    claimant_avatar_sha256: sha,
    reviewed_by_display_name: "Steward Juma",
    reviewed_by_handle: "juma",
    reviewed_by_avatar_sha256: sha,
  });
  assert.equal(claim.claimant_display_name, "Samuel N.");
  assert.equal(claim.claimant_avatar_sha256, sha);
  assert.equal(claim.reviewed_by_display_name, "Steward Juma");
  assert.equal(claim.reviewed_by_handle, "juma");

  const ts = N.normalizeAdminTownsquare({
    announcements: [{ event_id: "11".repeat(32), pubkey: pk, author_display_name: "Juma", author_handle: "juma", author_avatar_sha256: sha }],
    reported_posts: [{ event_id: "22".repeat(32), pubkey: pk, author_display_name: "Grace", author_handle: "grace", author_avatar_sha256: sha }],
    recent_posts: [{ event_id: "33".repeat(32), pubkey: pk, author_display_name: "Asha", author_handle: "asha", author_avatar_sha256: sha }],
  });
  assert.equal(ts.announcements[0].author_display_name, "Juma");
  assert.equal(ts.reported_posts[0].author_handle, "grace");
  assert.equal(ts.recent_posts[0].author_avatar_sha256, sha);

  const chats = N.normalizeAdminChats({
    community_groups: [{ slug: "group-coffee-1234", name: "Coffee", creator_pubkey: pk, creator_display_name: "Asha", creator_handle: "asha", creator_avatar_sha256: sha }],
  });
  assert.equal(chats.community_groups[0].creator_display_name, "Asha");
  assert.equal(chats.community_groups[0].creator_avatar_sha256, sha);

  const msg = N.normalizeGroupMessage({
    event_id: "44".repeat(32),
    pubkey: pk,
    content: "Hello",
    author_display_name: "Grace",
    author_handle: "grace",
    author_avatar_sha256: sha,
  });
  assert.equal(msg.author_display_name, "Grace");
  assert.equal(msg.author_avatar_sha256, sha);

  const audit = N.normalizeAuditEntry({
    seq: 7,
    steward_pubkey: pk,
    steward_display_name: "Juma",
    steward_handle: "juma",
    steward_avatar_sha256: sha,
    action: "merchant_claim_approve",
  });
  assert.equal(audit.steward_display_name, "Juma");
  assert.equal(audit.steward_handle, "juma");
  assert.equal(audit.steward_avatar_sha256, sha);
  assert.equal(N.formatAuditActionLabel(audit.action), "Merchant Claim Approve");
});

test("ADR-0006 §16.4: Merchants 3 sub-tabs, 460px Inspector Drawer, Human Member Picker, Anti-Hijack gate & Flat CSS craft", () => {
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");
  const adminCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "admin.css"), "utf8");
  const tokensCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "tokens.css"), "utf8");

  // 1. Merchants 3 calm underline sub-tabs + 460px Inspector Drawer + Human Member Picker + Anti-Hijack checkbox
  assert.ok(appJs.includes('label: "Claims Queue"'));
  assert.ok(appJs.includes('label: "Verified Shops ("'));
  assert.ok(appJs.includes('label: "Nearby Map Shops ("'));
  assert.ok(appJs.includes("function renderMerchantInspectorDrawer(perms)"));
  assert.ok(appJs.includes("function renderHumanMemberPicker(opts)"));
  assert.ok(appJs.includes('id: "claim-anti-hijack-check"'));
  assert.ok(
    appJs.includes("I verified in person or via a trusted steward that this member truly owns this shop"),
    "Mandatory Anti-Hijack confirmation copy must be present",
  );
  assert.ok(
    appJs.includes("disabled: d.saving || !d.antiHijackConfirmed"),
    "Approve & Publish Pin must stay disabled until Anti-Hijack checkbox is checked",
  );
  assert.ok(appJs.includes('"Approve & Publish Pin"'));
  assert.ok(appJs.includes('el("details", { className: "tech-details" }'));

  // 2. Flat Operations Desk CSS: 460px drawer, zero 4px border-left stripes, tightened radii, reduced motion
  assert.match(adminCss, /\.inspector-drawer\s*\{[^}]*width:\s*min\(460px,\s*100vw\)/);
  assert.equal(/border-left:\s*4px/i.test(adminCss), false, "All 4px colored left-border stripes must be removed");
  assert.ok(tokensCss.includes("--kijiji-radius-card: 12px;"));
  assert.ok(tokensCss.includes("--kijiji-radius-input: 8px;"));
  assert.ok(tokensCss.includes("--kijiji-radius-tag: 6px;"));
  assert.match(adminCss, /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]*\.inspector-drawer[\s\S]*transition:\s*none\s*!important/);
});

test("ADR-0006 §16.4: Operations Desk Home, WCAG dialog focus-trap, semantic buttons, icon-on-dark & plain-language copy", () => {
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");

  // 1. Home Pulse Bar + Needs Attention Inbox + 2-col Desk Grid + 4 roadmap tabs preserved
  assert.ok(appJs.includes('className: "pulse-bar"'));
  assert.ok(appJs.includes('"Needs Attention"'));
  assert.ok(appJs.includes("Everything is caught up"));
  assert.ok(appJs.includes('"home-desk-grid"'));
  assert.ok(appJs.includes('"Community Status"'));

  // 2. Members table renamed "Member" (never "Member Pubkey") + IdentityLockup rolled out
  assert.ok(appJs.includes('el("th", { text: "Member" })'));
  assert.equal(appJs.includes('el("th", { text: "Member Pubkey" })'), false);
  assert.equal(appJs.includes("function renderAuthorChip("), false, "Legacy renderAuthorChip must be replaced by renderIdentityLockup");

  // 3. Accessibility: Focus-trap + Esc + focus restore + semantic buttons + styled file upload + icon-on-dark
  assert.ok(appJs.includes("function captureDialogTrigger("));
  assert.ok(appJs.includes("function restoreDialogFocus("));
  assert.ok(appJs.includes('evt.key === "Tab"'));
  assert.ok(appJs.includes('evt.key === "Escape"'));
  assert.ok(appJs.includes('className: "course-cover-media-btn"'));
  assert.ok(appJs.includes('className: "course-cover-title-btn"'));
  assert.ok(appJs.includes("file-upload-trigger"));
  assert.equal(
    appJs.includes('el("div", { className: "course-cover-media" }'),
    false,
    "Clickable <div> on course cover must be replaced with semantic <button>",
  );
  assert.ok(
    appJs.includes('iconEl(isRemove ? "trash" : "check-circle", isRemove ? "icon-sm icon-on-dark" : "icon-sm")'),
    "Confirm Remove Post red button must apply icon-on-dark",
  );
  assert.ok(
    appJs.includes('isRestore ? "icon-sm" : "icon-sm icon-on-dark"'),
    "Confirm Emergency Archive / Confirm Remove Message red buttons must apply icon-on-dark",
  );

  // 4. Uniform single context-aware signing CTA (no competing disabled Sign & Publish (NIP-07) button)
  assert.equal(appJs.includes("Sign & Publish (NIP-07)"), false);

  // 5. Plain-language Steward copy (protocol jargon scrubbed from UI strings)
  for (const forbiddenUiCopy of [
    "DB Config Active",
    "Default .env Config",
    "OpenStreetMap Overpass",
    "Live NIP-43 member roster",
    "Append-only SHA-256 hash-chained log",
    "Community Identity & NIP-11 Discovery",
    "NIP-29 Community Groups",
    "SEC-SB-02A creator-bound",
    "Signed in with Nostr Extension (NIP-07)",
    "Course (30004)",
    "Lesson (30023)",
    "Official Group (30078)",
    "Announcement (kind:1)",
  ]) {
    assert.equal(
      appJs.includes(forbiddenUiCopy),
      false,
      `Expected steward-facing UI jargon "${forbiddenUiCopy}" to be scrubbed from apps/admin_web/js/app.js`,
    );
  }
  assert.equal(
    /["'`][^"'`\n]*\bVerifiedMerchant\b/.test(appJs),
    false,
    'Expected PascalCase "VerifiedMerchant" to be scrubbed from all UI string literals in apps/admin_web/js/app.js',
  );
});

test("Sprint I-1B Round 2 Remediation: CR-I1-01, CR-I1-02, CR-I1-04, CR-I1-05/06/08 & SEC-I1-L2/A1/A2", async () => {
  const sandbox = loadScriptInSandbox("js/app.js");
  const N = sandbox.KijijiAdminNormalizers;
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");
  const adminCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "admin.css"), "utf8");

  // 1. CR-I1-01: Nearby drawer declares mergeBtn before picker and directly updates mergeBtn.disabled in onSelectPubkey
  const nearbyIdx = appJs.indexOf('else if (d.kind === "nearby")');
  const claimIdx = appJs.indexOf('else if (d.kind === "claim")');
  assert.ok(nearbyIdx > 0 && claimIdx > nearbyIdx);
  const nearbySlice = appJs.slice(nearbyIdx, claimIdx);
  const mergeDeclIdx = nearbySlice.indexOf("const mergeBtn = el(");
  const pickerCallIdx = nearbySlice.indexOf("renderHumanMemberPicker(");
  assert.ok(mergeDeclIdx > 0 && pickerCallIdx > mergeDeclIdx, "mergeBtn must be declared before renderHumanMemberPicker");
  assert.ok(
    nearbySlice.includes('mergeBtn.disabled = d.saving || !HEX64_RE.test(String(pk || "").toLowerCase());'),
    "onSelectPubkey must directly toggle mergeBtn.disabled for manual 64-hex paste/clear (CR-I1-01)",
  );

  // 2. CR-I1-02: hasMemberStorefront cross-joins against verifiedMerchants when GET /members omits has_storefront
  const pkShop = "aa".repeat(32);
  const pkNoShop = "bb".repeat(32);
  const verifiedList = [
    { shop_pubkey: pkShop, has_storefront: true },
    { shop_pubkey: pkNoShop, has_storefront: false },
  ];
  assert.equal(N.hasMemberStorefront({ pubkey: pkShop, has_storefront: false }, verifiedList), true);
  assert.equal(N.hasMemberStorefront({ pubkey: pkNoShop, has_storefront: false }, verifiedList), false);
  assert.equal(N.hasMemberStorefront({ pubkey: pkNoShop, has_storefront: true }, verifiedList), true);
  assert.equal(N.hasMemberStorefront(null, verifiedList), false);
  assert.ok(appJs.includes("memberHasStorefront(vm)"), "Picker must use memberHasStorefront(vm)");
  assert.ok(appJs.includes("if (memberHasStorefront(m))"), "Members table must use memberHasStorefront(m)");

  // 3. CR-I1-04: renderHumanMemberPicker updates ONLY resultsHost in-place (zero full render()) & antiHijackCb toggles approveBtn.disabled directly
  const pickerFnMatch = appJs.match(/function renderHumanMemberPicker\(opts\)\s*\{([\s\S]*?)\n    \}/);
  assert.ok(pickerFnMatch, "Expected renderHumanMemberPicker(opts) in js/app.js");
  assert.equal(
    /\brender\s*\(\s*\)/.test(pickerFnMatch[1]),
    false,
    "renderHumanMemberPicker must update resultsHost in-place without calling full render() (CR-I1-04)",
  );
  assert.ok(pickerFnMatch[1].includes("resultsHost.replaceChildren("));

  const claimSlice = appJs.slice(claimIdx, appJs.indexOf("function renderMerchantsTab(perms)"));
  const antiHijackHandlerMatch = claimSlice.match(/antiHijackCb\.addEventListener\("change",\s*function\s*\(\)\s*\{([\s\S]*?)\}\);/);
  assert.ok(antiHijackHandlerMatch, "Expected antiHijackCb change listener in Claim Drawer");
  assert.equal(
    /\brender\s*\(\s*\)/.test(antiHijackHandlerMatch[1]),
    false,
    "antiHijackCb change handler must toggle approveBtn.disabled without full render() (CR-I1-04)",
  );
  assert.ok(antiHijackHandlerMatch[1].includes("approveBtn.disabled = d.saving || !d.antiHijackConfirmed;"));

  // 4. CR-I1-05 & CR-I1-06: claimant handle fallback, priorTrigger handoff, live claim coords update
  assert.ok(nearbySlice.includes("const priorTrigger = state.lastDialogTriggerEl;"));
  assert.ok(nearbySlice.includes("openShopInviteModal(osm, priorTrigger);"));
  assert.ok(claimSlice.includes("const claimantMember = findMemberByPubkey(claim.claimant_pubkey);"));
  assert.ok(claimSlice.includes("claimCoordsEl.textContent ="));

  // 5. CR-I1-08: .btn-positive:hover icon contrast
  assert.ok(adminCss.includes(".btn-positive:hover:not(:disabled) .icon"));

  // 6. SEC-I1-L2: Avatar cache failed Set capped at <= 512 (FIFO eviction)
  assert.equal(N.AVATAR_FAILED_MAX_ENTRIES, 512);
  let attempts = 0;
  const failingCache = N.createVolatileAvatarCache(
    () => {
      attempts += 1;
      return Promise.reject(new Error("404"));
    },
    8,
    3,
  );
  const sha = "12".repeat(32);
  const pk1 = "01".repeat(32);
  const pk2 = "02".repeat(32);
  const pk3 = "03".repeat(32);
  const pk4 = "04".repeat(32);
  await failingCache.ensure(pk1, sha);
  await failingCache.ensure(pk2, sha);
  await failingCache.ensure(pk3, sha);
  assert.equal(failingCache.failed.size, 3);
  await failingCache.ensure(pk4, sha);
  assert.equal(failingCache.failed.size, 3, "failed Set must never exceed configured cap (SEC-I1-L2)");
  assert.equal(failingCache.failed.has(pk1 + ":" + sha), false, "Oldest failed key must be evicted FIFO");
  assert.equal(failingCache.failed.has(pk4 + ":" + sha), true);
  assert.equal(attempts, 4);

  // 7. SEC-I1-A1 & SEC-I1-A2: dashboard gate on avatarCache.ensure & poll_secret wiped on QR expiry
  assert.ok(appJs.includes('else if (state.view === "dashboard") {\n          avatarCache.ensure('));
  const pollSecretWipes = [...appJs.matchAll(/if \(state\.qrChallenge\) state\.qrChallenge\.poll_secret = null;/g)];
  assert.ok(pollSecretWipes.length >= 3, "All 3 QR expiry paths must wipe state.qrChallenge.poll_secret (SEC-I1-A2)");
});

test("Fase A / FA2: Classroom Quiz Builder enforces CLASSROOM_QUIZ_MAX_QUESTIONS = 20 parity", () => {
  const sandbox = loadScriptInSandbox("js/app.js");
  const N = sandbox.KijijiAdminNormalizers;
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");

  assert.equal(N.CLASSROOM_QUIZ_MAX_QUESTIONS, 20);

  function makeQuestions(count) {
    const out = [];
    for (let i = 1; i <= count; i += 1) {
      out.push({
        id: `q${i}`,
        prompt_plain_text: `Question ${i}: What is a satoshi?`,
        choices: [
          { id: "a", text_plain_text: "One hundred-millionth of a bitcoin" },
          { id: "b", text_plain_text: "One thousandth of a bitcoin" },
        ],
        correct_choice_id: "a",
      });
    }
    return out;
  }

  // Exactly 20 questions passes cleanly
  const quiz20 = N.buildQuizSchemaV1({
    quizId: "bitcoin-basics-quiz",
    passThresholdPct: 80,
    questions: makeQuestions(20),
  });
  assert.equal(quiz20.schema_version, "1");
  assert.equal(quiz20.questions.length, 20);

  // 21 questions fails cleanly with a clear user-friendly error
  assert.throws(
    () =>
      N.buildQuizSchemaV1({
        quizId: "bitcoin-basics-quiz",
        passThresholdPct: 80,
        questions: makeQuestions(21),
      }),
    /at most 20 questions/i,
  );

  // buildLessonEventDraft with attachQuiz=true also rejects 21 questions
  assert.throws(
    () =>
      N.buildLessonEventDraft({
        slug: "lesson-quiz-cap",
        title: "Lesson Quiz Cap",
        courseSlug: "bitcoin-101",
        content: "Short lesson body.",
        attachQuiz: true,
        passThresholdPct: 80,
        questions: makeQuestions(21),
      }),
    /at most 20 questions/i,
  );

  // UI disables & guards Add Question at 20 and shows exact helper text
  assert.ok(
    appJs.includes("const atQuestionCap = d.questions.length >= CLASSROOM_QUIZ_MAX_QUESTIONS;"),
    "Quiz Builder must compute atQuestionCap against CLASSROOM_QUIZ_MAX_QUESTIONS",
  );
  assert.ok(
    appJs.includes("disabled: atQuestionCap,"),
    "Add Question button must be disabled when atQuestionCap is true",
  );
  assert.ok(
    appJs.includes("if (d.questions.length >= CLASSROOM_QUIZ_MAX_QUESTIONS) return;"),
    "Add Question click handler must guard against exceeding CLASSROOM_QUIZ_MAX_QUESTIONS",
  );
  assert.ok(
    appJs.includes('text: "Up to 20 questions per lesson quiz"'),
    "Quiz Builder must render helper text 'Up to 20 questions per lesson quiz'",
  );
});

// ==================== FASE B / SPRINT I-2 (LANE FB2): COMPLETE COURSE CREATOR STUDIO (ADR-0006 §17.3, §17.5, §17.7) ====================

test("ADR-0006 §17.2–§17.3 (FB2): api.js uploadClassroomMedia, scoped 5 MiB image preview (2 MiB avatars/covers untouched), 15 MiB audio buffer & kind:5 delete", async () => {
  const jpegBytes = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
  const mp3Bytes = Uint8Array.from([0x49, 0x44, 0x33, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xfb, 0x90, 0x64]);
  const expectedMp3Sha = crypto.createHash("sha256").update(mp3Bytes).digest("hex");
  const imgSha = "1a".repeat(32);
  const audSha = "2b".repeat(32);
  const imgUrl = `https://media.example/blossom/${imgSha}`;
  const audUrl = `https://media.example/blossom/${audSha}`;
  const expectedImgDataUrl = "data:image/jpeg;base64," + Buffer.from(jpegBytes).toString("base64");

  class MockFileReader {
    readAsDataURL(blob) {
      Promise.resolve().then(async () => {
        const ab = typeof blob.arrayBuffer === "function" ? await blob.arrayBuffer() : new ArrayBuffer(0);
        const b64 = Buffer.from(new Uint8Array(ab)).toString("base64");
        const mime = blob.forceDataUrlMime ?? blob.type ?? "application/octet-stream";
        this.result = `data:${mime};base64,${b64}`;
        if (typeof this.onload === "function") this.onload();
      });
    }
  }

  let mediaGetMode = "img_3mb";
  let sessionExpiredCalls = 0;
  const captured = [];

  const sandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://relay.example.community" },
    FileReader: MockFileReader,
    addEventListener() {},
    async fetch(url, opts) {
      captured.push({ url, method: opts.method, headers: opts.headers, body: opts.body });
      if (url === "/api/v1/admin/auth/qr-poll") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "adm_fb2_qr_tok",
              csrf_token: "csrf_fb2_qr",
              auth_method: "qr_app",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      if (url === "/api/v1/admin/auth/challenge") {
        return { ok: true, status: 200, async text() { return JSON.stringify({ challenge_id: "ch_fb2" }); } };
      }
      if (url === "/api/v1/admin/auth/login") {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              session_token: "adm_fb2_nip07_tok",
              csrf_token: "csrf_fb2_nip07",
              auth_method: "nip07",
              expires_at_unix: 1999999999,
            });
          },
        };
      }
      if (url === "/api/v1/admin/classroom/media-upload") {
        const ct = opts.headers["Content-Type"];
        const isAudio = ct.startsWith("audio/");
        return {
          ok: true,
          status: 201,
          async text() {
            return JSON.stringify({
              sha256: isAudio ? audSha : imgSha,
              url: isAudio ? audUrl : imgUrl,
              mime: ct,
              size_bytes: opts.body.byteLength,
              media_kind: isAudio ? "audio" : "image",
            });
          },
        };
      }
      if (url === `/api/v1/admin/classroom/media/${imgSha}`) {
        if (mediaGetMode === "img_3mb") {
          return {
            ok: true,
            status: 200,
            headers: { get: (k) => (k.toLowerCase() === "content-type" ? "image/jpeg" : null) },
            async blob() {
              return {
                type: "image/jpeg",
                size: 3 * 1024 * 1024,
                async arrayBuffer() {
                  return jpegBytes.buffer.slice(jpegBytes.byteOffset, jpegBytes.byteOffset + jpegBytes.byteLength);
                },
              };
            },
          };
        }
        if (mediaGetMode === "img_over_5mb") {
          return {
            ok: true,
            status: 200,
            headers: { get: (k) => (k.toLowerCase() === "content-type" ? "image/jpeg" : null) },
            async blob() {
              return {
                type: "image/jpeg",
                size: 5 * 1024 * 1024 + 1,
                async arrayBuffer() { return jpegBytes.buffer; },
              };
            },
          };
        }
      }
      if (url === `/api/v1/admin/classroom/covers/${imgSha}`) {
        return {
          ok: true,
          status: 200,
          headers: { get: (k) => (k.toLowerCase() === "content-type" ? "image/jpeg" : null) },
          async blob() {
            return {
              type: "image/jpeg",
              size: 3 * 1024 * 1024,
              async arrayBuffer() { return jpegBytes.buffer; },
            };
          },
        };
      }
      if (url === `/api/v1/admin/classroom/media/${audSha}`) {
        if (mediaGetMode === "aud_ok") {
          return {
            ok: true,
            status: 200,
            headers: {
              get: (k) =>
                k.toLowerCase() === "content-type"
                  ? "audio/mpeg"
                  : k.toLowerCase() === "content-length"
                    ? String(mp3Bytes.byteLength)
                    : null,
            },
            async arrayBuffer() {
              return mp3Bytes.buffer.slice(mp3Bytes.byteOffset, mp3Bytes.byteOffset + mp3Bytes.byteLength);
            },
          };
        }
        if (mediaGetMode === "aud_over_15mb_len") {
          return {
            ok: true,
            status: 200,
            headers: {
              get: (k) =>
                k.toLowerCase() === "content-type"
                  ? "audio/mpeg"
                  : k.toLowerCase() === "content-length"
                    ? String(15 * 1024 * 1024 + 1)
                    : null,
            },
            async arrayBuffer() {
              throw new Error("Must reject Content-Length > 15 MiB before reading arrayBuffer");
            },
          };
        }
        if (mediaGetMode === "aud_over_15mb_buf") {
          return {
            ok: true,
            status: 200,
            headers: { get: (k) => (k.toLowerCase() === "content-type" ? "audio/mpeg" : null) },
            async arrayBuffer() {
              return { byteLength: 15 * 1024 * 1024 + 1 };
            },
          };
        }
        if (mediaGetMode === "aud_401") {
          return {
            ok: false,
            status: 401,
            async text() { return JSON.stringify({ code: "SESSION_EXPIRED", error: "Session expired" }); },
          };
        }
      }
      return { ok: true, status: 200, async text() { return JSON.stringify({ ok: true }); } };
    },
  });

  assert.equal(sandbox.KijijiApi.MAX_COVER_BYTES, 2 * 1024 * 1024);
  assert.equal(sandbox.KijijiApi.MAX_CLASSROOM_IMAGE_BYTES, 5 * 1024 * 1024);
  assert.equal(sandbox.KijijiApi.MAX_CLASSROOM_AUDIO_BYTES, 15 * 1024 * 1024);

  const api = sandbox.KijijiApi.createAdminApi({
    onSessionExpired() {
      sessionExpiredCalls += 1;
    },
  });
  await api.pollQrChallenge("c_fb2", "s_fb2");

  // 1. Upload <= 5 MiB image & <= 15 MiB audio
  const imgFile = {
    type: "image/jpeg",
    size: jpegBytes.byteLength,
    async arrayBuffer() { return jpegBytes.buffer.slice(jpegBytes.byteOffset, jpegBytes.byteOffset + jpegBytes.byteLength); },
  };
  const upImg = await api.uploadClassroomMedia(imgFile);
  assert.deepEqual(
    { ...upImg },
    { sha256: imgSha, url: imgUrl, mime: "image/jpeg", size_bytes: jpegBytes.byteLength, media_kind: "image" },
  );
  assert.equal(captured.at(-1).url, "/api/v1/admin/classroom/media-upload");
  assert.equal(captured.at(-1).headers["X-Kijiji-Csrf"], "csrf_fb2_qr");

  const audFile = {
    type: "audio/mpeg",
    size: mp3Bytes.byteLength,
    async arrayBuffer() { return mp3Bytes.buffer.slice(mp3Bytes.byteOffset, mp3Bytes.byteOffset + mp3Bytes.byteLength); },
  };
  const upAud = await api.uploadClassroomMedia(audFile);
  assert.equal(upAud.media_kind, "audio");
  assert.equal(upAud.sha256, audSha);

  // Rejects > 5 MiB image, > 15 MiB audio, SVG, and video/mp4 before calling fetch
  const countBeforeBad = captured.length;
  await assert.rejects(
    () => api.uploadClassroomMedia({ type: "image/png", size: 5 * 1024 * 1024 + 1, async arrayBuffer() { return new ArrayBuffer(0); } }),
    (err) => err.code === "MEDIA_TOO_LARGE",
  );
  await assert.rejects(
    () => api.uploadClassroomMedia({ type: "audio/ogg", size: 15 * 1024 * 1024 + 1, async arrayBuffer() { return new ArrayBuffer(0); } }),
    (err) => err.code === "MEDIA_TOO_LARGE",
  );
  await assert.rejects(
    () => api.uploadClassroomMedia({ type: "image/svg+xml", size: 10, async arrayBuffer() { return new ArrayBuffer(10); } }),
    (err) => err.code === "INVALID_MEDIA_MIME",
  );
  await assert.rejects(
    () => api.uploadClassroomMedia({ type: "video/mp4", size: 10, async arrayBuffer() { return new ArrayBuffer(10); } }),
    (err) => err.code === "INVALID_MEDIA_MIME",
  );
  assert.equal(captured.length, countBeforeBad);

  // 2. Scoped 5 MiB image preview accepts 3 MiB on classroom media while 2 MiB cap stays intact on course covers
  mediaGetMode = "img_3mb";
  const imgDataUrl = await api.fetchClassroomMediaImageDataUrl(imgSha);
  assert.equal(imgDataUrl, expectedImgDataUrl);
  assert.equal(captured.at(-1).url, `/api/v1/admin/classroom/media/${imgSha}`);

  await assert.rejects(
    () => api.fetchClassroomCoverDataUrl(imgSha),
    (err) => err.code === "COVER_TOO_LARGE",
    "Course covers must keep existing 2 MiB cap untouched",
  );

  mediaGetMode = "img_over_5mb";
  await assert.rejects(
    () => api.fetchClassroomMediaImageDataUrl(imgSha),
    (err) => err.code === "MEDIA_TOO_LARGE",
  );

  // 3. Audio buffer fetch enforces <= 15 MiB on Content-Length & ArrayBuffer byteLength
  mediaGetMode = "aud_ok";
  const ab = await api.fetchClassroomMediaAudioBuffer(audSha);
  assert.equal(ab.byteLength, mp3Bytes.byteLength);

  mediaGetMode = "aud_over_15mb_len";
  await assert.rejects(
    () => api.fetchClassroomMediaAudioBuffer(audSha),
    (err) => err.code === "MEDIA_TOO_LARGE",
  );

  mediaGetMode = "aud_over_15mb_buf";
  await assert.rejects(
    () => api.fetchClassroomMediaAudioBuffer(audSha),
    (err) => err.code === "MEDIA_TOO_LARGE",
  );

  // 4. deleteClassroomEventNip07 (kind:5) & createClassroomSignRequest (kind:5 support)
  const signedKind5 = {
    id: "aa".repeat(32),
    pubkey: "bb".repeat(32),
    created_at: 1735300000,
    kind: 5,
    tags: [["-"], ["a", `30023:${"bb".repeat(32)}:old-lesson`], ["k", "30023"]],
    content: "Removed by author",
    sig: "cc".repeat(64),
    extra_key: "stripped",
  };
  await api.deleteClassroomEventNip07(signedKind5);
  assert.equal(captured.at(-1).method, "POST");
  assert.equal(captured.at(-1).url, "/api/v1/admin/classroom/delete");
  const delBody = JSON.parse(captured.at(-1).body);
  assert.equal(delBody.event.kind, 5);
  assert.equal("extra_key" in delBody.event, false);

  await assert.rejects(
    () => api.deleteClassroomEventNip07({ ...signedKind5, kind: 30023 }),
    (err) => err.code === "INVALID_CLASSROOM_DELETE_KIND",
  );

  await api.createClassroomSignRequest({
    kind: 5,
    tags: signedKind5.tags,
    content: "Removed by author",
    summary_label: "Permanent Delete: Old Lesson",
  });
  assert.equal(captured.at(-1).url, "/api/v1/admin/classroom/sign-requests");
  assert.equal(JSON.parse(captured.at(-1).body).kind, 5);

  await assert.rejects(
    () => api.createClassroomSignRequest({ kind: 1, tags: [["-"]], content: "x", summary_label: "bad" }),
    (err) => err.code === "INVALID_CLASSROOM_KIND",
  );

  // 5. NIP-07 audio upload computes NIP-98 payload SHA-256 over raw audio bytes
  sandbox.nostr = {
    async signEvent(ev) {
      return { ...ev, pubkey: "11".repeat(32), id: "22".repeat(32), sig: "33".repeat(64) };
    },
  };
  await api.loginWithNip07();
  await api.uploadClassroomMedia(audFile);
  const nipCall = captured.at(-1);
  assert.ok(nipCall.headers.Authorization.startsWith("Nostr "));
  const nip98 = JSON.parse(Buffer.from(nipCall.headers.Authorization.slice(6), "base64").toString("utf8"));
  assert.deepEqual(nip98.tags[2], ["payload", expectedMp3Sha]);

  // 6. 401 on audio buffer triggers single-fire onSessionExpired
  mediaGetMode = "aud_401";
  await assert.rejects(() => api.fetchClassroomMediaAudioBuffer(audSha), (err) => err.status === 401);
  assert.equal(sessionExpiredCalls, 1);
  assert.equal(api.isAuthenticated(), false);
});

test("ADR-0006 §17.1 & §17.7 (FB2): additive tags, Modules <= 32, linear Markdown pinned images, YouTube validator, Quiz 2..=6 & kind:5 builder", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");
  const pk = "aa".repeat(32);
  const imgSha = "cd".repeat(32);
  const audSha = "ef".repeat(32);
  const pinnedImgUrl = `https://media.example/blossom/${imgSha}`;
  const pinnedAudUrl = `https://media.example/blossom/${audSha}`;
  const lessonRef1 = `30023:${pk}:lesson-one`;
  const lessonRef2 = `30023:${pk}:lesson-two`;

  // 1. Course additive tags (status, publish_at_unix, pacing_mode, require_sequential_order, require_quiz_pass, cohort_start_unix, unlocked_lesson, 4-element module)
  const courseDraft = N.buildCourseEventDraft({
    slug: "savings-cohort",
    title: "Savings Cohort",
    description: "Weekly circular savings course.",
    allowedRoles: ["tourist", "neighbor"],
    educatorPubkey: pk,
    lessonRefs: [lessonRef1, lessonRef2],
    status: "scheduled",
    publishAtUnix: 1767225600,
    pacingMode: "relative_days",
    requireSequentialOrder: true,
    requireQuizPass: true,
    cohortStartUnix: 1767312000,
    unlockedLessons: [lessonRef2],
    modules: [
      { id: "week-1", title: "Week 1: Foundations", order: 0 },
      { id: "week-2", title: "Week 2: Practice", order: 1 },
    ],
    createdAt: 1735300000,
  });
  const cTags = Array.from(courseDraft.event.tags, (t) => Array.from(t));
  assert.deepEqual(cTags.find((t) => t[0] === "status"), ["status", "scheduled"]);
  assert.deepEqual(cTags.find((t) => t[0] === "publish_at_unix"), ["publish_at_unix", "1767225600"]);
  assert.deepEqual(cTags.find((t) => t[0] === "pacing_mode"), ["pacing_mode", "relative_days"]);
  assert.deepEqual(cTags.find((t) => t[0] === "require_sequential_order"), ["require_sequential_order", "true"]);
  assert.deepEqual(cTags.find((t) => t[0] === "require_quiz_pass"), ["require_quiz_pass", "true"]);
  assert.deepEqual(cTags.find((t) => t[0] === "cohort_start_unix"), ["cohort_start_unix", "1767312000"]);
  assert.deepEqual(cTags.find((t) => t[0] === "unlocked_lesson"), ["unlocked_lesson", lessonRef2]);
  assert.deepEqual(
    cTags.filter((t) => t[0] === "module"),
    [
      ["module", "week-1", "Week 1: Foundations", "0"],
      ["module", "week-2", "Week 2: Practice", "1"],
    ],
  );

  // Scheduled without publishAtUnix fails closed; draft WITH publishAtUnix fails closed; > 32 modules fails closed
  assert.throws(
    () => N.buildCourseEventDraft({ slug: "s1", title: "S1", allowedRoles: ["neighbor"], status: "scheduled" }),
    /publish date/i,
  );
  assert.throws(
    () => N.buildCourseEventDraft({ slug: "s2", title: "S2", allowedRoles: ["neighbor"], status: "draft", publishAtUnix: 1767225600 }),
    /only be set when visibility is Scheduled/i,
  );
  const thirtyThreeMods = Array.from({ length: 33 }, (_, i) => ({ id: `m-${i + 1}`, title: `Mod ${i + 1}`, order: i }));
  assert.throws(
    () => N.buildCourseEventDraft({ slug: "s3", title: "S3", allowedRoles: ["neighbor"], modules: thirtyThreeMods }),
    /at most 32 modules/i,
  );

  // 2. YouTube validator exact parity with crates/core-protocol-engine/src/classroom.rs
  assert.equal(N.extractYoutubeVideoId("https://youtu.be/dQw4w9WgXcQ"), "dQw4w9WgXcQ");
  assert.equal(N.extractYoutubeVideoId("https://youtu.be:443/dQw4w9WgXcQ?t=42"), "dQw4w9WgXcQ");
  assert.equal(N.extractYoutubeVideoId("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=12"), "dQw4w9WgXcQ");
  assert.equal(N.extractYoutubeVideoId("https://m.youtube.com/watch?v=dQw4w9WgXcQ"), "dQw4w9WgXcQ");
  assert.equal(N.extractYoutubeVideoId("https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"), "dQw4w9WgXcQ");
  for (const badYt of [
    "http://youtu.be/dQw4w9WgXcQ",
    "https://youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.youtube.com:8443/watch?v=dQw4w9WgXcQ",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ&v=12345678901",
    "https://youtu.be/shortid",
    "https://youtu.be/dQw4w9WgXcQ/extra",
    "https://vimeo.com/123456789",
    "https://user@youtu.be/dQw4w9WgXcQ",
    "https://youtu.be/dQw4w9WgXcQ%20",
    "https://www.youtube.com/embed/dQw4w9WgXcQ",
    "javascript:alert(1)",
  ]) {
    assert.equal(N.extractYoutubeVideoId(badYt), null, `Expected YouTube validator to reject: ${badYt}`);
  }

  // 3. Linear zero-backtracking Markdown pinned-image validator
  assert.equal(
    N.validateMarkdownPinnedImagesLinear(`Intro\n\n![Step [1] diagram](${pinnedImgUrl})\n\n![Alt](<${pinnedImgUrl}> "Title")`).ok,
    true,
  );
  for (const badMd of [
    "![Tracker](https://evil.example/pixel.png)",
    "![RefStyle][img1]\n\n[img1]: https://evil.example/x.png",
    "![ShortcutRef]",
    `[ext]: https://evil.example/leak.jpg`,
    `![EmptyRef][]`,
  ]) {
    assert.equal(
      N.validateMarkdownPinnedImagesLinear(badMd).ok,
      false,
      `Expected validateMarkdownPinnedImagesLinear to reject: ${badMd}`,
    );
  }

  // Inline image block round-trip in markdownToNotionBlocks <-> notionBlocksToMarkdown
  const imgBlocks = N.markdownToNotionBlocks(`# Visual Lesson\n\n![Wallet diagram](${pinnedImgUrl})\n\nNext paragraph.`);
  assert.deepEqual(Array.from(imgBlocks, (b) => b.type), ["heading1", "image", "paragraph"]);
  assert.equal(imgBlocks[1].url, pinnedImgUrl);
  assert.equal(imgBlocks[1].sha256, imgSha);
  const backMd = N.notionBlocksToMarkdown(imgBlocks);
  assert.ok(backMd.includes(`![Wallet diagram](${pinnedImgUrl})`));

  // 4. Lesson additive tags, self-prerequisite guard, media tags & Quiz 2..=6 choices
  const sixChoices = ["a", "b", "c", "d", "e", "f"].map((id) => ({ id, text_plain_text: `Option ${id.toUpperCase()}` }));
  const lessonDraft = N.buildLessonEventDraft({
    slug: "lesson-two",
    title: "Lesson Two",
    courseSlug: "savings-cohort",
    content: `# Step 2\n\n![Diagram](${pinnedImgUrl})`,
    status: "published",
    unlockAtUnix: 1767400000,
    unlockAfterDays: 7,
    dripAnchor: "previous_lesson",
    prerequisite: lessonRef1,
    requireQuizPass: true,
    moduleId: "week-2",
    hasAssignment: true,
    audioUrl: pinnedAudUrl,
    audioDurationSecs: 245,
    videoUrl: "https://youtu.be/dQw4w9WgXcQ",
    authorPubkey: pk,
    attachQuiz: true,
    passThresholdPct: 80,
    questions: [
      {
        id: "q1",
        prompt_plain_text: "Pick the right choice out of 6",
        choices: sixChoices,
        correct_choice_id: "f",
      },
    ],
    createdAt: 1735300100,
  });
  const lTags = Array.from(lessonDraft.event.tags, (t) => Array.from(t));
  assert.deepEqual(lTags.find((t) => t[0] === "status"), ["status", "published"]);
  assert.deepEqual(lTags.find((t) => t[0] === "unlock_at_unix"), ["unlock_at_unix", "1767400000"]);
  assert.deepEqual(lTags.find((t) => t[0] === "unlock_after_days"), ["unlock_after_days", "7"]);
  assert.deepEqual(lTags.find((t) => t[0] === "drip_anchor"), ["drip_anchor", "previous_lesson"]);
  assert.deepEqual(lTags.find((t) => t[0] === "prerequisite"), ["prerequisite", lessonRef1]);
  assert.deepEqual(lTags.find((t) => t[0] === "require_quiz_pass"), ["require_quiz_pass", "true"]);
  assert.deepEqual(lTags.find((t) => t[0] === "module"), ["module", "week-2"]);
  assert.deepEqual(lTags.find((t) => t[0] === "has_assignment"), ["has_assignment", "true"]);
  assert.deepEqual(lTags.find((t) => t[0] === "audio_url"), ["audio_url", pinnedAudUrl]);
  assert.deepEqual(lTags.find((t) => t[0] === "audio_duration"), ["audio_duration", "245"]);
  assert.deepEqual(lTags.find((t) => t[0] === "video_url"), ["video_url", "https://youtu.be/dQw4w9WgXcQ"]);
  assert.equal(lessonDraft.quiz.questions[0].choices.length, 6);
  assert.equal(lessonDraft.quiz.questions[0].correct_choice_id, "f");

  // Rejects self-prerequisite, 1 choice, 7 choices, external image, bad video URL
  assert.throws(
    () =>
      N.buildLessonEventDraft({
        slug: "lesson-two",
        title: "Self Prereq",
        content: "Body",
        authorPubkey: pk,
        prerequisite: lessonRef2,
      }),
    /cannot require itself/i,
  );
  assert.throws(
    () =>
      N.buildQuizSchemaV1({
        quizId: "q-bad-7",
        passThresholdPct: 80,
        questions: [
          {
            id: "q1",
            prompt_plain_text: "Too many choices",
            choices: ["a", "b", "c", "d", "e", "f", "g"].map((id) => ({ id, text_plain_text: id })),
            correct_choice_id: "a",
          },
        ],
      }),
    /between 2 and 6/i,
  );
  assert.throws(
    () => N.buildLessonEventDraft({ slug: "bad-vid", title: "Bad Vid", content: "Hi", videoUrl: "https://vimeo.com/123" }),
    /YouTube/i,
  );

  // 5. kind:5 Permanent Delete builder strict 3-key allowlist (["-"], ["a", ...], ["k", ...])
  const delDraft = N.buildClassroomDeleteEventDraft({
    targets: [lessonRef2, `30004:${pk}:savings-cohort`],
    summaryTitle: "Savings Cohort",
    reason: "Retired cohort",
    createdAt: 1735300200,
  });
  assert.equal(delDraft.event.kind, 5);
  assert.equal(delDraft.d_slug, "lesson-two");
  assert.equal(delDraft.summary_label, "Permanent Delete: Savings Cohort");
  assert.deepEqual(Array.from(delDraft.event.tags, (t) => Array.from(t)), [
    ["-"],
    ["a", lessonRef2],
    ["a", `30004:${pk}:savings-cohort`],
    ["k", "30004"],
    ["k", "30023"],
  ]);
  assert.throws(() => N.buildClassroomDeleteEventDraft({ targets: [] }), /between 1 and 64/i);
  assert.throws(() => N.buildClassroomDeleteEventDraft({ targets: [`1:${pk}:not-classroom`] }), /Invalid Classroom coordinate/i);

  // 6. Normalizers preserve new §17.1 DTO fields & strip untrusted URLs fail-closed
  const normCourse = N.normalizeClassroomCourse({
    d_slug: "savings-cohort",
    title: "Savings Cohort",
    allowed_roles: ["tourist"],
    status: "scheduled",
    publish_at_unix: 1767225600,
    pacing_mode: "manual",
    require_sequential_order: true,
    require_quiz_pass: true,
    cohort_start_unix: 1767312000,
    unlocked_lessons: [lessonRef1, "bad-ref"],
    modules: [
      { id: "m2", title: "Second", order: 2 },
      { id: "m1", title: "First", order: 1 },
    ],
  });
  assert.equal(normCourse.status, "scheduled");
  assert.equal(normCourse.pacing_mode, "manual");
  assert.deepEqual(Array.from(normCourse.unlocked_lessons), [lessonRef1]);
  assert.deepEqual(Array.from(normCourse.modules, (m) => m.id), ["m1", "m2"]);

  const normLesson = N.normalizeClassroomLesson({
    d_slug: "lesson-two",
    title: "Lesson Two",
    status: "draft",
    unlock_after_days: 5,
    drip_anchor: "cohort_start",
    prerequisite: lessonRef1,
    require_quiz_pass: false,
    module_id: "m1",
    has_assignment: true,
    audio_url: "https://evil.example/not-blossom.mp3",
    audio_duration_secs: 90,
    video_url: "https://evil.example/watch?v=dQw4w9WgXcQ",
  });
  assert.equal(normLesson.status, "draft");
  assert.equal(normLesson.unlock_after_days, 5);
  assert.equal(normLesson.drip_anchor, "cohort_start");
  assert.equal(normLesson.require_quiz_pass, false);
  assert.equal(normLesson.has_assignment, true);
  assert.equal(normLesson.audio_url, null, "Untrusted external audio_url must normalize to null");
  assert.equal(normLesson.video_url, null, "Non-YouTube video_url must normalize to null");
});

test("ADR-0006 §17.3 & §17.7 (FB2 / C-3.1): Lazy single-buffer Web Audio player (on-Play decode, <= 1 buffer, <= 15 MiB, seek ±5s/±15s/Home/End, Retry, dispose)", async () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");
  const sha1 = "a1".repeat(32);
  const sha2 = "b2".repeat(32);

  let fetchCalls = 0;
  let shouldFailFetch = false;
  let returnOversized = false;
  const createdContexts = [];

  class FakeAudioContext {
    constructor() {
      this.currentTime = 0;
      this.state = "running";
      this.closed = false;
      this.sources = [];
      this.destination = {};
      createdContexts.push(this);
    }
    async decodeAudioData() {
      return { duration: 120 };
    }
    createBufferSource() {
      const src = {
        buffer: null,
        startedAt: null,
        stopped: false,
        disconnected: false,
        onended: null,
        connect() {},
        start(_when, offset) {
          this.startedAt = offset;
        },
        stop() {
          this.stopped = true;
        },
        disconnect() {
          this.disconnected = true;
        },
      };
      this.sources.push(src);
      return src;
    }
    close() {
      this.closed = true;
      return Promise.resolve();
    }
  }

  let knownDuration = null;
  const player = N.createLazyAudioPlayerController({
    async fetchAudioBuffer() {
      fetchCalls += 1;
      if (shouldFailFetch) throw new Error("Network failure");
      if (returnOversized) return { byteLength: 15 * 1024 * 1024 + 1, slice() { return this; } };
      return new Uint8Array([1, 2, 3, 4]).buffer;
    },
    createAudioContext() {
      return new FakeAudioContext();
    },
    onDurationKnown(_sha, secs) {
      knownDuration = secs;
    },
  });

  // 1. Strictly lazy: ZERO fetch or AudioContext creation before Play click!
  assert.equal(fetchCalls, 0);
  assert.equal(createdContexts.length, 0);
  assert.equal(player.getSnapshot().decodedBufferCount, 0);

  // 2. First play fetches & decodes lazily, holds 1 buffer
  await player.play(sha1);
  assert.equal(fetchCalls, 1);
  assert.equal(createdContexts.length, 1);
  assert.equal(player.getSnapshot().status, "playing");
  assert.equal(player.getSnapshot().decodedBufferCount, 1);
  assert.equal(knownDuration, 120);

  // 3. Seek +15s, -5s, End, Home, Pause
  player.seekBy(15);
  assert.equal(createdContexts[0].sources.at(-1).startedAt, 15);
  player.seekBy(-5);
  assert.equal(createdContexts[0].sources.at(-1).startedAt, 10);
  player.seekTo(120);
  assert.equal(createdContexts[0].sources.at(-1).startedAt, 0);
  player.seekTo(45);
  player.pause();
  assert.equal(player.getSnapshot().status, "paused");
  assert.equal(player.getSnapshot().currentTimeSecs, 45);

  // 4. Playing second track disposes first AudioContext & keeps strictly <= 1 buffer in RAM
  await player.play(sha2);
  assert.equal(createdContexts[0].closed, true, "Previous AudioContext must be closed when switching tracks");
  assert.equal(createdContexts.length, 2);
  assert.equal(player.getSnapshot().sha256, sha2);
  assert.equal(player.getSnapshot().decodedBufferCount, 1);

  // 5. Error state + Retry recovery
  shouldFailFetch = true;
  await player.play(sha1);
  assert.equal(player.getSnapshot().status, "error");
  assert.equal(player.getSnapshot().decodedBufferCount, 0);
  shouldFailFetch = false;
  await player.retry();
  assert.equal(player.getSnapshot().status, "playing");
  assert.equal(player.getSnapshot().sha256, sha1);

  // 6. Rejects > 15 MiB buffer before decoding
  returnOversized = true;
  await player.play(sha2);
  assert.equal(player.getSnapshot().status, "error");
  assert.match(player.getSnapshot().errorMessage, /15 MB/i);
  assert.equal(player.getSnapshot().decodedBufferCount, 0);
  returnOversized = false;

  // 7. dispose() tears down completely on lesson switch / Studio exit / logout / pagehide
  await player.play(sha1);
  const lastCtx = createdContexts.at(-1);
  player.dispose();
  assert.equal(lastCtx.closed, true);
  assert.equal(player.getSnapshot().status, "idle");
  assert.equal(player.getSnapshot().hasDecodedBuffer, false);
  assert.equal(player.getSnapshot().decodedBufferCount, 0);
});

test("ADR-0006 §17.5 & §17.7 (FB2 / C-1.2..C-3.3): Gallery 4 filters, Read-Only Educator, Modules, 2-Step Signing, Unsaved/Delete alertdialogs, WCAG contrast & zero jargon", () => {
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");
  const adminCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "admin.css"), "utf8");

  // 1. 4 Gallery filter pills (All Active hides Archived!)
  const sampleCourses = [
    { d_slug: "c-pub", status: "published" },
    { d_slug: "c-draft", status: "draft" },
    { d_slug: "c-sched", status: "scheduled" },
    { d_slug: "c-arch", status: "archived" },
  ];
  assert.deepEqual(
    Array.from(N.filterCoursesByGalleryTab(sampleCourses, "all_active"), (c) => c.d_slug),
    ["c-pub", "c-draft", "c-sched"],
  );
  assert.deepEqual(
    Array.from(N.filterCoursesByGalleryTab(sampleCourses, "published"), (c) => c.d_slug),
    ["c-pub"],
  );
  assert.deepEqual(
    Array.from(N.filterCoursesByGalleryTab(sampleCourses, "drafts_scheduled"), (c) => c.d_slug),
    ["c-draft", "c-sched"],
  );
  assert.deepEqual(
    Array.from(N.filterCoursesByGalleryTab(sampleCourses, "archived"), (c) => c.d_slug),
    ["c-arch"],
  );

  // 2. Non-author Educator Read-Only guard vs Owner/BoardAdmin
  const authorPk = "11".repeat(32);
  const otherPk = "22".repeat(32);
  const courseObj = { d_slug: "c1", author_pubkey: authorPk, lesson_refs: [`30023:${authorPk}:l1`] };
  assert.equal(N.canEditCourseForUser(courseObj, authorPk, { canWriteClassroom: true, isOwner: false, isBoardAdmin: false }), true);
  assert.equal(N.canEditCourseForUser(courseObj, otherPk, { canWriteClassroom: true, isOwner: false, isBoardAdmin: false }), false);
  assert.equal(N.canEditCourseForUser(courseObj, otherPk, { canWriteClassroom: true, isOwner: true, isBoardAdmin: false }), true);
  assert.equal(N.canEditCourseForUser(courseObj, otherPk, { canWriteClassroom: true, isOwner: false, isBoardAdmin: true }), true);

  // 3. Unlinked / orphan lesson detection & 409 ADMIN_CLASSROOM_LESSON_IN_USE plain-language mapping
  const unlinked = N.getCourseUnlinkedLessons(courseObj, [
    { d_slug: "l1", course_slug: "c1", author_pubkey: authorPk },
    { d_slug: "l2", course_slug: "c1", author_pubkey: authorPk },
  ]);
  assert.deepEqual(Array.from(unlinked, (u) => u.lesson.d_slug), ["l2"]);
  assert.match(
    N.formatClassroomApiError({ code: "ADMIN_CLASSROOM_LESSON_IN_USE", message: "raw" }),
    /still linked in another active course/i,
  );

  // 4. Zero window.confirm/alert/prompt, zero <audio>/<iframe, dead-end 3-step wizard removed
  assert.equal(/\bwindow\.(?:confirm|alert|prompt)\b/.test(appJs), false);
  assert.equal(/createElement\s*\(\s*["']audio["']\s*\)/.test(appJs), false);
  assert.equal(/createElement\s*\(\s*["']iframe["']\s*\)/.test(appJs), false);
  assert.equal(appJs.includes("function renderCourseWizard("), false);

  // 5. Required Course Studio UI primitives, modals, drawers, 2-step recovery, focus preservation & WCAG semantics
  for (const requiredMarker of [
    "function renderCreateCourseModal(perms)",
    "Waiting for Phone Signature",
    "function renderCourseSettingsDrawer(perms)",
    "function renderUnsavedChangesModal()",
    "function renderPermanentDeleteModal(perms)",
    'role: "alertdialog"',
    'text: "Keep Editing"',
    'text: "Discard Changes"',
    'window.addEventListener("beforeunload"',
    'id: "studio-live-region"',
    'data-focus-id',
    '"Save Order"',
    '"Unlock Now"',
    '"Re-Lock"',
    '"Not yet in syllabus"',
    '"Finish Step 2: Update Course Syllabus"',
    '"Retry Permanent Delete"',
    '"Permanent Delete"',
    '"Archive Instead"',
    '"Insert block after block "',
    '"Homework / Ask Educator"',
    '"Mark Correct"',
    'role: "radiogroup"',
    '"Locked Banner Preview"',
    'text: "Reset Quiz"',
    "studioAudioPlayer.dispose();",
    "state.classroomMediaImageCache.clear();",
  ]) {
    assert.ok(appJs.includes(requiredMarker), `Expected Course Studio marker "${requiredMarker}" in apps/admin_web/js/app.js`);
  }

  // 6. renderPendingSignBanner must scrub raw req.d_slug from primary badge line & use renderSignKindBadge (Permanent Delete for kind:5)
  const pendingBannerMatch = appJs.match(/function renderPendingSignBanner\(\)\s*\{([\s\S]*?)\n    \}/);
  assert.ok(pendingBannerMatch, "Expected renderPendingSignBanner() in js/app.js");
  assert.equal(
    pendingBannerMatch[1].includes('el("span", { className: "pill pill-neutral mono", text: req.d_slug })'),
    false,
    "renderPendingSignBanner must scrub raw req.d_slug from primary badge row",
  );
  assert.ok(pendingBannerMatch[1].includes("renderSignKindBadge(req)"));
  assert.ok(pendingBannerMatch[1].includes('el("details", { className: "tech-details" }'));

  // 7. Operations Desk CSS craft, WCAG contrast/hit-target fixes & reduced-motion coverage
  assert.match(adminCss, /\.studio-layout\s*\{[^}]*grid-template-columns:\s*280px\s+minmax\(0,\s*1fr\)/);
  assert.match(adminCss, /\.notion-block-toolbar\s*\{[^}]*opacity:\s*1;/);
  assert.match(adminCss, /\.notion-icon-btn\s*\{[^}]*min-width:\s*32px;[^}]*min-height:\s*32px;/);
  assert.match(adminCss, /\.notion-icon-btn:focus-visible\s*\{/);
  assert.match(adminCss, /\.quiz-correct-btn\.is-correct\s*\{[^}]*background-color:\s*#E9F6EF;[^}]*color:\s*#134E31;/);
  assert.match(adminCss, /\.studio-audio-time\s*\{[^}]*font-variant-numeric:\s*tabular-nums;/);
  assert.match(adminCss, /\.mobile-preview-frame\s*\{[^}]*max-width:\s*390px;/);
  assert.match(
    adminCss,
    /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]*\.studio-insert-trigger[\s\S]*\.quiz-correct-btn[\s\S]*transition:\s*none\s*!important/,
  );
});

test("ADR-0006 §17.7 (FB2 Remediation): DSG-FB2-01..04 WCAG/ARIA, M-03 audio MIME normalization, M-04 stale upload race guard & L-05 duration DOM sync", async () => {
  const adminCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "admin.css"), "utf8");
  const tokensCss = fs.readFileSync(path.join(ADMIN_WEB_DIR, "styles", "tokens.css"), "utf8");
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");
  const { KijijiAdminNormalizers: N } = loadScriptInSandbox("js/app.js");

  // 1. DSG-FB2-01: .mobile-preview-header .field-hint uses --kijiji-color-ink-on-espresso-muted with WCAG >= 9.0:1 contrast on espresso
  assert.match(
    adminCss,
    /\.mobile-preview-header\s+\.field-hint\s*\{[^}]*color:\s*var\(--kijiji-color-ink-on-espresso-muted\);/,
  );
  const espressoHex = tokensCss.match(/--kijiji-color-surface-espresso:\s*(#[0-9a-fA-F]{6})/)?.[1];
  const mutedOnEspressoHex = tokensCss.match(/--kijiji-color-ink-on-espresso-muted:\s*(#[0-9a-fA-F]{6})/)?.[1];
  assert.ok(espressoHex && mutedOnEspressoHex, "Expected espresso & ink-on-espresso-muted tokens in tokens.css");
  const relLuminance = (hex) => {
    const ch = [1, 3, 5].map((i) => {
      const s = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
      return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
  };
  const l1 = relLuminance(mutedOnEspressoHex);
  const l2 = relLuminance(espressoHex);
  const contrastRatio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  assert.ok(contrastRatio >= 9.0, `Expected WCAG AAA contrast >= 9.0:1, got ${contrastRatio.toFixed(2)}:1`);

  // 2. DSG-FB2-02: Quiz Builder uses role="group", choice-letter aria-label on correctBtn, and labeled inputs in Studio Header & Quiz Builder
  assert.match(
    appJs,
    /const\s+choicesGroup\s*=\s*el\(\s*"div",\s*\{[\s\S]*?role:\s*"group",/,
  );
  assert.ok(appJs.includes('"Mark choice " + choiceLetter + " as correct answer"'));
  assert.ok(appJs.includes('"Choice " + choiceLetter + " marked as correct answer"'));
  assert.match(appJs, /const\s+titleInput\s*=\s*el\(\s*"input",\s*\{[\s\S]*?"aria-label":\s*"Lesson title",/);
  assert.match(appJs, /const\s+summaryInput\s*=\s*el\(\s*"input",\s*\{[\s\S]*?"aria-label":\s*"Lesson summary",/);
  assert.match(appJs, /const\s+promptIn\s*=\s*el\(\s*"input",\s*\{[\s\S]*?"aria-label":\s*"Question " \+ String\(qIdx \+ 1\) \+ " prompt",/);
  assert.match(appJs, /const\s+chInput\s*=\s*el\(\s*"input",\s*\{[\s\S]*?"aria-label":\s*"Choice " \+ choiceLetter \+ " text",/);
  assert.match(appJs, /const\s+expIn\s*=\s*el\(\s*"input",\s*\{[\s\S]*?"aria-label":\s*"Optional explanation for question " \+ String\(qIdx \+ 1\),/);

  // 3. DSG-FB2-03 & DSG-FB2-04: data-focus-id moved onto focusable <input type="file">; .studio-audio-player has role="region" + aria-label
  assert.match(
    appJs,
    /const\s+audioFileIn\s*=\s*el\(\s*"input",\s*\{[\s\S]*?"data-focus-id":\s*"lesson-audio-upload-trigger",/,
  );
  const audioLblBlock = appJs.match(/const\s+audioUploadLbl\s*=\s*el\(\s*"label",\s*\{([\s\S]*?)\},/);
  assert.ok(audioLblBlock, "Expected audioUploadLbl definition");
  assert.equal(audioLblBlock[1].includes("data-focus-id"), false, "data-focus-id must not remain on <label>");
  assert.match(
    appJs,
    /const\s+host\s*=\s*el\(\s*"div",\s*\{\s*className:\s*"studio-audio-player",\s*role:\s*"region",\s*"aria-label":\s*"Lesson audio player",/,
  );

  // 4. M-03: normalizeClassroomMediaMime normalizes audio/x-m4a, audio/m4a, application/ogg & empty-type extension fallback safely
  const audSha = "44".repeat(32);
  const audUrl = `https://media.example/blossom/${audSha}`;
  const capturedHeaders = [];
  const apiSandbox = loadScriptInSandbox("js/api.js", {
    location: { origin: "https://admin.example" },
    async fetch(url, opts = {}) {
      if (url === "/api/v1/admin/auth/qr/poll") {
        return {
          ok: true,
          status: 200,
          headers: new Map(),
          async text() {
            return JSON.stringify({
              status: "approved",
              session_token: "tok_m03",
              csrf_token: "csrf_m03",
              expires_at: Math.floor(Date.now() / 1000) + 1800,
            });
          },
        };
      }
      capturedHeaders.push(opts.headers);
      return {
        ok: true,
        status: 200,
        headers: new Map(),
        async text() {
          return JSON.stringify({
            sha256: audSha,
            url: audUrl,
            mime: opts.headers["Content-Type"],
            size_bytes: 4,
            media_kind: "audio",
          });
        },
      };
    },
  });

  const normFn = apiSandbox.KijijiApi.normalizeClassroomMediaMime;
  assert.equal(normFn("audio/x-m4a", "talk.m4a"), "audio/mp4");
  assert.equal(normFn("audio/m4a; codecs=mp4a.40.2", "talk.m4a"), "audio/mp4");
  assert.equal(normFn("application/ogg", "clip.ogg"), "audio/ogg");
  assert.equal(normFn("", "voice.mp3"), "audio/mpeg");
  assert.equal(normFn("", "voice.OGG"), "audio/ogg");
  assert.equal(normFn("", "voice.M4A"), "audio/mp4");
  assert.equal(normFn("image/svg+xml", "spoof.m4a"), "image/svg+xml");
  assert.equal(normFn("video/mp4", "spoof.m4a"), "video/mp4");
  assert.equal(normFn("", "payload.exe"), "");
  assert.equal(N.normalizeClassroomMediaMime("audio/x-m4a", "talk.m4a"), "audio/mp4");

  const api = apiSandbox.KijijiApi.createAdminApi();
  await api.pollQrChallenge("c_m03", "s_m03");
  const sampleBuf = new Uint8Array([1, 2, 3, 4]);
  const makeFakeAudioFile = (type, name) => ({
    type,
    name,
    size: sampleBuf.byteLength,
    async arrayBuffer() {
      return sampleBuf.buffer.slice(0);
    },
  });

  await api.uploadClassroomMedia(makeFakeAudioFile("audio/x-m4a", "lesson.m4a"));
  assert.equal(capturedHeaders.at(-1)["Content-Type"], "audio/mp4");
  await api.uploadClassroomMedia(makeFakeAudioFile("application/ogg", "lesson.ogg"));
  assert.equal(capturedHeaders.at(-1)["Content-Type"], "audio/ogg");
  await api.uploadClassroomMedia(makeFakeAudioFile("", "lesson.m4a"));
  assert.equal(capturedHeaders.at(-1)["Content-Type"], "audio/mp4");
  await api.uploadClassroomMedia(makeFakeAudioFile("", "lesson.mp3"));
  assert.equal(capturedHeaders.at(-1)["Content-Type"], "audio/mpeg");

  // Non-empty unsupported MIME MUST stay rejected even with .m4a extension
  const sentBeforeReject = capturedHeaders.length;
  await assert.rejects(
    () => api.uploadClassroomMedia(makeFakeAudioFile("image/svg+xml", "evil.m4a")),
    (err) => err.code === "INVALID_MEDIA_MIME",
  );
  await assert.rejects(
    () => api.uploadClassroomMedia(makeFakeAudioFile("video/mp4", "clip.m4a")),
    (err) => err.code === "INVALID_MEDIA_MIME",
  );
  await assert.rejects(
    () => api.uploadClassroomMedia(makeFakeAudioFile("", "bad.exe")),
    (err) => err.code === "INVALID_MEDIA_MIME",
  );
  assert.equal(capturedHeaders.length, sentBeforeReject);
  assert.ok(appJs.includes("const mime = normalizeClassroomMediaMime(selectedFile.type, selectedFile.name);"));

  // 5. M-04: Stale async upload race guard aborts mutations across lesson switch, draft swap, block deletion, and epoch wipe
  const draftA = { slug: "lesson-a", audioUrl: null };
  const draftB = { slug: "lesson-b", audioUrl: null };
  const blkA = { id: "blk_1", type: "image", url: "" };
  const live = {
    classroomMediaSessionEpoch: 1,
    lessonSessionSeq: 5,
    lessonDraft: draftA,
    lessonBlocks: [blkA],
  };
  const imgSnap = { epoch: 1, lessonSeq: 5, targetDraft: draftA, targetBlock: blkA };
  const audSnap = { epoch: 1, lessonSeq: 5, targetDraft: draftA, targetBlock: null };
  assert.equal(N.isLessonUploadStillCurrent(imgSnap, live), true);
  assert.equal(N.isLessonUploadStillCurrent(audSnap, live), true);

  // Switch lesson (increments lessonSessionSeq and swaps lessonDraft) -> both uploads MUST abort
  const switchedState = { ...live, lessonSessionSeq: 6, lessonDraft: draftB, lessonBlocks: [] };
  assert.equal(N.isLessonUploadStillCurrent(imgSnap, switchedState), false);
  assert.equal(N.isLessonUploadStillCurrent(audSnap, switchedState), false);

  // Same lesson but inline image block deleted before upload resolves -> image upload aborts, audio unaffected
  const blockRemovedState = { ...live, lessonBlocks: [] };
  assert.equal(N.isLessonUploadStillCurrent(imgSnap, blockRemovedState), false);
  assert.equal(N.isLessonUploadStillCurrent(audSnap, blockRemovedState), true);

  // Session epoch incremented (logout/expiry) -> both abort
  const expiredState = { ...live, classroomMediaSessionEpoch: 2 };
  assert.equal(N.isLessonUploadStillCurrent(imgSnap, expiredState), false);
  assert.equal(N.isLessonUploadStillCurrent(audSnap, expiredState), false);

  // Verify wiring inside uploadInlineImageBlockToBlossom, uploadLessonAudioToBlossom & loadLessonIntoStudio
  assert.ok(appJs.includes("lessonSessionSeq: 0,"));
  assert.match(appJs, /function\s+loadLessonIntoStudio\([\s\S]*?state\.lessonSessionSeq\s*\+=\s*1;/);
  assert.match(
    appJs,
    /async\s+function\s+uploadInlineImageBlockToBlossom\([\s\S]*?const\s+lessonSeq\s*=\s*state\.lessonSessionSeq;[\s\S]*?const\s+targetDraft\s*=\s*state\.lessonDraft;[\s\S]*?targetBlock:\s*blk[\s\S]*?if\s*\(!isLessonUploadStillCurrent\(uploadSnap,\s*state\)\)\s*return;/,
  );
  assert.match(
    appJs,
    /async\s+function\s+uploadLessonAudioToBlossom\([\s\S]*?const\s+lessonSeq\s*=\s*state\.lessonSessionSeq;[\s\S]*?const\s+targetDraft\s*=\s*state\.lessonDraft;[\s\S]*?if\s*\(!isLessonUploadStillCurrent\(uploadSnap,\s*state\)\)\s*return;/,
  );

  // 6. L-05: onDurationKnown syncs #lesson-audio-duration-secs DOM input immediately
  assert.match(
    appJs,
    /onDurationKnown\(sha256,\s*secs\)\s*\{[\s\S]*?state\.lessonDraft\.audioDurationSecs\s*=\s*secs;[\s\S]*?document\.getElementById\("lesson-audio-duration-secs"\)[\s\S]*?durEl\.value\s*=\s*String\(secs\);/,
  );
});
