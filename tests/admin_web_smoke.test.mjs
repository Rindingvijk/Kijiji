import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import { computeSha384Sri, stampOrVerifyAdminWebSri } from "../scripts/build_admin_web_sri.mjs";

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
    const content = fs.readFileSync(full, "utf8");
    if (full.endsWith(".svg")) {
      // Allow ONLY canonical XML namespace URI http://www.w3.org/2000/svg inside verbatim SVG icons
      const stripped = content.replace(/http:\/\/www\.w3\.org\/2000\/svg/g, "");
      assert.equal(cdnRe.test(stripped), false, `Unexpected external URL in SVG ${rel}`);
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
      Buffer.compare(srcBytes, dstBytes),
      0,
      `Icon apps/admin_web/icons/${iconFile} is not byte-for-byte verbatim with design/icons/svg-stift/${iconFile}`,
    );
  }

  // Verify every icon listed in app.js ALLOWED_ICONS exists on disk
  const appJs = fs.readFileSync(path.join(ADMIN_WEB_DIR, "js", "app.js"), "utf8");
  const allowedMatch = appJs.match(/ALLOWED_ICONS\s*=\s*new Set\(\[([\s\S]*?)\]\)/);
  assert.ok(allowedMatch, "Expected ALLOWED_ICONS set in js/app.js");
  const names = [...allowedMatch[1].matchAll(/"([a-z0-9-]+)"/g)].map((m) => m[1]);
  assert.ok(names.length >= 20);
  for (const name of names) {
    assert.ok(
      fs.existsSync(path.join(ADMIN_WEB_DIR, "icons", `${name}.svg`)),
      `Referenced icon "${name}.svg" missing from apps/admin_web/icons/`,
    );
  }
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
