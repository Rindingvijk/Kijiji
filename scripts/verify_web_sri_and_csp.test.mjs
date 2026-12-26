import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { stampOrVerifyAdminWebSri } from "./build_admin_web_sri.mjs";
import {
  verifyAdminWebBundle,
  verifyCaddySecurityHeaders,
  verifyRepoCaddyfiles,
  verifyStrictCsp,
  verifyStrictCspValue,
} from "./verify_web_sri_and_csp.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const VALID_WEB_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

function htmlWithCsp(csp) {
  return `<!DOCTYPE html>
<html>
<head>
  <meta name="referrer" content="no-referrer">
  <meta http-equiv="Content-Security-Policy" content="${csp}">
</head>
<body></body>
</html>`;
}

test("SEC-P4S6-CODE-04: real tracked apps/client_flutter/web/index.html passes verifyStrictCsp", () => {
  const indexHtml = fs.readFileSync(
    path.join(REPO_ROOT, "apps", "client_flutter", "web", "index.html"),
    "utf8",
  );
  const res = verifyStrictCsp(indexHtml);
  assert.equal(res.ok, true, `Expected tracked index.html to pass CSP check: ${res.errors.join("; ")}`);
  assert.deepEqual(res.errors, []);
});

test("SEC-P4S6-CODE-04: accepts valid optional strict directives ('self' / 'none' / img-src data:)", () => {
  const csp = `${VALID_WEB_CSP}; font-src 'self'; media-src 'none'; worker-src 'self'; manifest-src 'self'; child-src 'none'; frame-src 'none'; form-action 'self'`;
  const res = verifyStrictCspValue(csp);
  assert.equal(res.ok, true, res.errors.join("; "));
});

test("SEC-P4S6-CODE-04: rejects wildcards, broad schemes, external origins, and unauthorized data:/blob: across ALL optional directives", () => {
  const badDirectives = [
    ["font-src *", "wildcard"],
    ["font-src *.example.com", "wildcard"],
    ["img-src 'self' http:", "http"],
    ["img-src 'self' data: https://cdn.example.com", "https"],
    ["img-src 'self' blob:", "blob:"],
    ["img-src 'none' data:", "cannot combine 'none'"],
    ["img-src 'none' https:", "cannot combine 'none'"],
    ["style-src 'self' http://evil.example", "http"],
    ["style-src 'self' https://fonts.googleapis.com", "https"],
    ["style-src 'self' //cdn.evil.example", "protocol-relative"],
    ["style-src 'self' evil.example", "unauthorized token"],
    ["style-src 'self' 'unsafe-inline'", "'unsafe-inline'"],
    ["media-src data:", "data:"],
    ["media-src 'self' https:", "https"],
    ["worker-src *", "wildcard"],
    ["worker-src blob:", "blob:"],
    ["manifest-src http://evil.example", "http"],
    ["child-src *", "wildcard"],
    ["frame-src https://evil.example", "https"],
    ["form-action https://evil.example", "https"],
    ["script-src-elem 'unsafe-eval'", "'unsafe-eval'"],
    ["font-src ws:", "ws"],
    ["font-src wss:", "wss:"],
    ["font-src ftp://evil.example", "external scheme"],
    ["font-src", "must not be empty"],
  ];

  for (const [badDir, expectedReason] of badDirectives) {
    // Strip existing style-src or img-src when overriding those directives so we test the directive itself, not duplicate errors
    const dirName = badDir.split(/\s+/)[0];
    const baseParts = VALID_WEB_CSP.split(";")
      .map((p) => p.trim())
      .filter((p) => !p.startsWith(`${dirName} `) && p !== dirName);
    const mutatedCsp = [...baseParts, badDir].join("; ");

    const res = verifyStrictCsp(htmlWithCsp(mutatedCsp));
    assert.equal(res.ok, false, `Expected "${badDir}" to be rejected`);
    assert.ok(
      res.errors.some((e) => e.toLowerCase().includes(expectedReason.toLowerCase())),
      `Expected error for "${badDir}" to mention "${expectedReason}", got: ${res.errors.join(" | ")}`,
    );
  }
});

test("SEC-P4S6-CODE-04: rejects weakened required directives (ws:, wss://origin, missing frame-ancestors, duplicates)", () => {
  const cases = [
    VALID_WEB_CSP.replace("connect-src 'self' wss:", "connect-src 'self' ws:"),
    VALID_WEB_CSP.replace("connect-src 'self' wss:", "connect-src 'self' wss://relay.evil.example"),
    VALID_WEB_CSP.replace("; frame-ancestors 'none'", ""),
    `${VALID_WEB_CSP}; style-src 'none'`,
  ];

  for (const badCsp of cases) {
    const res = verifyStrictCspValue(badCsp);
    assert.equal(res.ok, false, `Expected "${badCsp}" to fail`);
  }
});

test("OPS-P4S6-04 #1: committed infra/caddy/Caddyfile and infra/caddy/Caddyfile.local pass full verification", () => {
  const res = verifyRepoCaddyfiles(REPO_ROOT);
  assert.equal(res.ok, true, `Expected repo Caddyfiles to pass: ${res.errors.join("\n")}`);
  assert.deepEqual(res.checked, ["infra/caddy/Caddyfile", "infra/caddy/Caddyfile.local"]);
});

test("OPS-P4S6-04 #1: rejects Caddyfile with weakened CSP, missing no-referrer, exposed /metrics or /readyz, or missing media sandbox", () => {
  const prodCaddy = fs.readFileSync(path.join(REPO_ROOT, "infra", "caddy", "Caddyfile"), "utf8");

  // 1. Weakened HTTP CSP (optional font-src * injected into actual header directive)
  const weakCsp = prodCaddy.replace(
    "frame-ancestors 'none'\"",
    "frame-ancestors 'none'; font-src *\"",
  );
  assert.notEqual(weakCsp, prodCaddy);
  const weakCspRes = verifyCaddySecurityHeaders(weakCsp, { requireTlsAndHsts: true });
  assert.equal(weakCspRes.ok, false);
  assert.ok(weakCspRes.errors.some((e) => e.toLowerCase().includes("wildcard")));

  // 2. Missing frame-ancestors 'none' in HTTP CSP header
  const noFrameAncestors = prodCaddy.replace("; frame-ancestors 'none'\"", "\"");
  assert.notEqual(noFrameAncestors, prodCaddy);
  const noFrameRes = verifyCaddySecurityHeaders(noFrameAncestors, { requireTlsAndHsts: true });
  assert.equal(noFrameRes.ok, false);
  assert.ok(noFrameRes.errors.some((e) => e.includes("frame-ancestors")));

  // 3. Missing Referrer-Policy: no-referrer
  const weakRef = prodCaddy.replace('Referrer-Policy "no-referrer"', 'Referrer-Policy "origin"');
  const weakRefRes = verifyCaddySecurityHeaders(weakRef, { requireTlsAndHsts: true });
  assert.equal(weakRefRes.ok, false);
  assert.ok(weakRefRes.errors.some((e) => e.includes("Referrer-Policy")));

  // 4. Exposed /metrics on primary host
  const exposedMetrics = prodCaddy.replace(" /metrics /metrics/*", "");
  const exposedMetricsRes = verifyCaddySecurityHeaders(exposedMetrics, { requireTlsAndHsts: true });
  assert.equal(exposedMetricsRes.ok, false);
  assert.ok(exposedMetricsRes.errors.some((e) => e.includes("/metrics")));

  // 5. Exposed /readyz on primary host
  const exposedReadyz = prodCaddy.replace(" /readyz /readyz/*", "");
  const exposedReadyzRes = verifyCaddySecurityHeaders(exposedReadyz, { requireTlsAndHsts: true });
  assert.equal(exposedReadyzRes.ok, false);
  assert.ok(exposedReadyzRes.errors.some((e) => e.includes("/readyz")));

  // 6. Weakened TLS 1.1 allowed in production Caddyfile
  const weakTls = prodCaddy.replace("protocols tls1.2 tls1.3", "protocols tls1.1 tls1.3");
  const weakTlsRes = verifyCaddySecurityHeaders(weakTls, { requireTlsAndHsts: true });
  assert.equal(weakTlsRes.ok, false);
  assert.ok(weakTlsRes.errors.some((e) => e.includes("tls1.2 tls1.3")));

  // 7. Missing media sandbox CSP
  const noMediaSandbox = prodCaddy.replace(
    'Content-Security-Policy "default-src \'none\'; sandbox"',
    'Content-Security-Policy "default-src \'self\'"',
  );
  const noMediaSandboxRes = verifyCaddySecurityHeaders(noMediaSandbox, { requireTlsAndHsts: true });
  assert.equal(noMediaSandboxRes.ok, false);
  assert.ok(noMediaSandboxRes.errors.some((e) => e.includes("sandbox")));

  // 8. Overriding upstream Cache-Control on isolated media host (breaks Class B-1/B-2 private, no-store)
  const overrideCache = prodCaddy.replace(
    'Content-Security-Policy "default-src \'none\'; sandbox"',
    'Content-Security-Policy "default-src \'none\'; sandbox"\n\t\tCache-Control "public, max-age=3600"',
  );
  const overrideCacheRes = verifyCaddySecurityHeaders(overrideCache, { requireTlsAndHsts: true });
  assert.equal(overrideCacheRes.ok, false);
  assert.ok(overrideCacheRes.errors.some((e) => e.includes("Cache-Control")));
});

test("OPS-P4S6-04 #1: Caddyfile.local passes without HSTS/ACME while still enforcing CSP, no-referrer, 404 blocks, and media sandbox", () => {
  const localCaddy = fs.readFileSync(
    path.join(REPO_ROOT, "infra", "caddy", "Caddyfile.local"),
    "utf8",
  );
  const okRes = verifyCaddySecurityHeaders(localCaddy, {
    requireTlsAndHsts: false,
    label: "infra/caddy/Caddyfile.local",
  });
  assert.equal(okRes.ok, true, okRes.errors.join("\n"));

  // Stripping /healthz block from Caddyfile.local must fail
  const exposedHealthz = localCaddy.replace(" /healthz /healthz/*", "");
  const badRes = verifyCaddySecurityHeaders(exposedHealthz, { requireTlsAndHsts: false });
  assert.equal(badRes.ok, false);
  assert.ok(badRes.errors.some((e) => e.includes("/healthz")));
});

test("CR-P5S1-07 / SEC-P5S1-07: rejects comma-injected CSP3 multi-policy and non-[a-z0-9-] directive names", () => {
  // 1. Comma-injected CSP3 multi-policy
  const commaInjected = `${VALID_WEB_CSP}, default-src *`;
  const commaRes = verifyStrictCspValue(commaInjected);
  assert.equal(commaRes.ok, false, "Expected comma-injected CSP3 policy to fail closed");
  assert.ok(
    commaRes.errors.some((e) => e.toLowerCase().includes("comma")),
    `Expected comma error, got: ${commaRes.errors.join(" | ")}`,
  );

  // 2. Comma inside a valid-looking directive token
  const inlineComma = VALID_WEB_CSP.replace("style-src 'self'", "style-src 'self',");
  const inlineCommaRes = verifyStrictCspValue(inlineComma);
  assert.equal(inlineCommaRes.ok, false);
  assert.ok(inlineCommaRes.errors.some((e) => e.toLowerCase().includes("comma")));

  // 3. Non-[a-z0-9-] directive names (underscore, colon, punctuation, unicode)
  for (const badDirective of [
    "font_src 'self'",
    "script-src: 'self'",
    "img$src 'self'",
    "default.src 'self'",
  ]) {
    const res = verifyStrictCspValue(`${VALID_WEB_CSP}; ${badDirective}`);
    assert.equal(res.ok, false, `Expected invalid directive name "${badDirective}" to fail closed`);
    assert.ok(
      res.errors.some((e) => e.toLowerCase().includes("invalid csp directive name")),
      `Expected invalid directive name error for "${badDirective}", got: ${res.errors.join(" | ")}`,
    );
  }
});

test("CR-P5S1-07 / SEC-P5S1-07: rejects matcher-scoped CSP weakening, scoped Cache-Control overrides, nested-only required headers & handle_path probe overlaps", () => {
  const prodCaddy = fs.readFileSync(path.join(REPO_ROOT, "infra", "caddy", "Caddyfile"), "utf8");

  // 1. Matcher-scoped block weakening CSP on primary host (single-line AND multi-line)
  const scopedCspSingleLine = prodCaddy.replace(
    "handle_path /app/* {",
    'header /app/* { Content-Security-Policy "default-src *" }\n\thandle_path /app/* {',
  );
  assert.notEqual(scopedCspSingleLine, prodCaddy);
  const scopedSingleRes = verifyCaddySecurityHeaders(scopedCspSingleLine, { requireTlsAndHsts: true });
  assert.equal(scopedSingleRes.ok, false, "Expected single-line matcher-scoped CSP override to fail");
  assert.ok(
    scopedSingleRes.errors.some((e) => e.includes("scoped(/app/*)") && e.toLowerCase().includes("wildcard")),
    `Expected scoped(/app/*) wildcard CSP error, got: ${scopedSingleRes.errors.join(" | ")}`,
  );

  const scopedCspMultiLine = prodCaddy.replace(
    "handle_path /app/* {",
    'header /app/* {\n\t\tContent-Security-Policy "default-src *"\n\t}\n\thandle_path /app/* {',
  );
  const scopedMultiRes = verifyCaddySecurityHeaders(scopedCspMultiLine, { requireTlsAndHsts: true });
  assert.equal(scopedMultiRes.ok, false, "Expected multi-line matcher-scoped CSP override to fail");
  assert.ok(
    scopedMultiRes.errors.some((e) => e.includes("scoped(/app/*)") && e.toLowerCase().includes("wildcard")),
    `Expected scoped(/app/*) wildcard CSP error, got: ${scopedMultiRes.errors.join(" | ")}`,
  );

  // 2. Matcher-scoped single-line Cache-Control override on isolated media host
  const scopedCacheMedia = prodCaddy.replace(
    "handle @blossom_routes {",
    'header @blossom_routes Cache-Control "public"\n\thandle @blossom_routes {',
  );
  assert.notEqual(scopedCacheMedia, prodCaddy);
  const scopedCacheRes = verifyCaddySecurityHeaders(scopedCacheMedia, { requireTlsAndHsts: true });
  assert.equal(scopedCacheRes.ok, false, "Expected scoped @blossom_routes Cache-Control override to fail");
  assert.ok(
    scopedCacheRes.errors.some(
      (e) => e.includes("scoped(@blossom_routes)") && e.includes("Cache-Control"),
    ),
    `Expected scoped Cache-Control error, got: ${scopedCacheRes.errors.join(" | ")}`,
  );

  // 3. Moving required Referrer-Policy ONLY into a nested handle block must NOT satisfy site-global requirement
  const nestedOnlyReferrer = prodCaddy
    .replace('\t\tReferrer-Policy "no-referrer"\n', "")
    .replace(
      "handle_path /app/* {",
      'handle_path /app/* {\n\t\theader Referrer-Policy "no-referrer"',
    );
  assert.notEqual(nestedOnlyReferrer, prodCaddy);
  const nestedOnlyRes = verifyCaddySecurityHeaders(nestedOnlyReferrer, { requireTlsAndHsts: true });
  assert.equal(nestedOnlyRes.ok, false, "Expected nested-only Referrer-Policy to fail global check");
  assert.ok(
    nestedOnlyRes.errors.some((e) => e.includes("Referrer-Policy")),
    `Expected missing global Referrer-Policy error, got: ${nestedOnlyRes.errors.join(" | ")}`,
  );

  // 4. handle_path matcher overlapping /metrics, /health, /healthz, or /readyz fails closed
  for (const overlappingHandler of [
    "handle_path /metrics* {\n\t\treverse_proxy relay-server:8080\n\t}",
    "handle_path /health/* {\n\t\treverse_proxy relay-server:8080\n\t}",
    "handle_path /healthz* {\n\t\treverse_proxy relay-server:8080\n\t}",
    "handle_path /readyz {\n\t\treverse_proxy relay-server:8080\n\t}",
  ]) {
    const mutated = prodCaddy.replace("handle_path /app/* {", `${overlappingHandler}\n\thandle_path /app/* {`);
    const res = verifyCaddySecurityHeaders(mutated, { requireTlsAndHsts: true });
    assert.equal(res.ok, false, `Expected "${overlappingHandler}" to fail closed`);
    assert.ok(
      res.errors.some((e) => e.includes("handle_path") && e.includes("overlaps protected internal path")),
      `Expected handle_path overlap error, got: ${res.errors.join(" | ")}`,
    );
  }
});

test("ADR-0006 §9.2: allows frame-src https://www.youtube-nocookie.com ONLY in Web Companion index.html & Caddy /app/*, rejecting all bypasses fail-closed", () => {
  const indexHtml = fs.readFileSync(
    path.join(REPO_ROOT, "apps", "client_flutter", "web", "index.html"),
    "utf8",
  );
  assert.ok(
    indexHtml.includes("frame-src https://www.youtube-nocookie.com; object-src 'none'"),
    "index.html must include exact narrow frame-src https://www.youtube-nocookie.com",
  );
  assert.equal(verifyStrictCsp(indexHtml).ok, true);

  // Positive: verifyStrictCspValue permits exact frame-src https://www.youtube-nocookie.com ONLY when opted in
  const narrowWebCsp = `${VALID_WEB_CSP}; frame-src https://www.youtube-nocookie.com`;
  assert.equal(
    verifyStrictCspValue(narrowWebCsp, { allowYoutubeNoCookieFrame: true }).ok,
    true,
  );
  assert.equal(
    verifyStrictCspValue(narrowWebCsp, { allowYoutubeNoCookieFrame: false }).ok,
    false,
    "frame-src https://www.youtube-nocookie.com MUST be rejected when allowYoutubeNoCookieFrame=false",
  );
  assert.equal(
    verifyStrictCspValue(narrowWebCsp).ok,
    false,
    "default verifyStrictCspValue MUST fail closed on frame-src https://www.youtube-nocookie.com",
  );

  // Negative: every bypass attempt in Web Companion HTML (allowYoutubeNoCookieFrame=true) MUST fail closed
  const bypasses = [
    `${VALID_WEB_CSP}; frame-src https://www.youtube.com`,
    `${VALID_WEB_CSP}; frame-src https://evil.example`,
    `${VALID_WEB_CSP}; frame-src https://*.youtube-nocookie.com`,
    `${VALID_WEB_CSP}; frame-src https:`,
    `${VALID_WEB_CSP}; frame-src https://www.youtube-nocookie.com/embed`,
    `${VALID_WEB_CSP}; frame-src 'none' https://www.youtube-nocookie.com`,
    VALID_WEB_CSP.replace(
      "script-src 'self' 'wasm-unsafe-eval'",
      "script-src 'self' 'wasm-unsafe-eval' https://www.youtube-nocookie.com",
    ),
    VALID_WEB_CSP.replace(
      "img-src 'self' data:",
      "img-src 'self' data: https://www.youtube-nocookie.com",
    ),
    `${VALID_WEB_CSP}; child-src https://www.youtube-nocookie.com`,
  ];
  for (const badCsp of bypasses) {
    const res = verifyStrictCsp(htmlWithCsp(badCsp));
    assert.equal(res.ok, false, `Expected bypass CSP to fail closed: "${badCsp}"`);
  }

  // Negative: Caddy site-level CSP MUST NOT allow frame-src https://www.youtube-nocookie.com!
  const prodCaddy = fs.readFileSync(path.join(REPO_ROOT, "infra", "caddy", "Caddyfile"), "utf8");
  const siteLevelYoutubeCaddy = prodCaddy.replace(
    'Content-Security-Policy "default-src \'self\'; script-src \'self\' \'wasm-unsafe-eval\'; style-src \'self\'; img-src \'self\' data:; connect-src \'self\' wss:; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'"',
    'Content-Security-Policy "default-src \'self\'; script-src \'self\' \'wasm-unsafe-eval\'; style-src \'self\'; img-src \'self\' data:; connect-src \'self\' wss:; frame-src https://www.youtube-nocookie.com; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'"',
  );
  assert.notEqual(siteLevelYoutubeCaddy, prodCaddy);
  const siteRes = verifyCaddySecurityHeaders(siteLevelYoutubeCaddy, { requireTlsAndHsts: true });
  assert.equal(siteRes.ok, false, "Site-level Caddy CSP must remain strictly frame-free");
  assert.ok(
    siteRes.errors.some((e) => e.toLowerCase().includes("https")),
    `Expected site-level https rejection, got: ${siteRes.errors.join(" | ")}`,
  );

  // Negative: non-/app/* scoped Caddy block (e.g. /admin/*) MUST NOT allow youtube-nocookie frame-src!
  const adminYoutubeCaddy = prodCaddy.replace(
    "handle_path /app/* {",
    'handle_path /admin/* {\n\t\theader Content-Security-Policy "default-src \'self\'; script-src \'self\' \'wasm-unsafe-eval\'; style-src \'self\'; img-src \'self\' data:; connect-src \'self\' wss:; frame-src https://www.youtube-nocookie.com; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'"\n\t}\n\thandle_path /app/* {',
  );
  const adminRes = verifyCaddySecurityHeaders(adminYoutubeCaddy, { requireTlsAndHsts: true });
  assert.equal(adminRes.ok, false, "/admin/* must remain strictly frame-free");

  // Negative: weakening /app/* CSP to www.youtube.com fails closed!
  const weakAppCaddy = prodCaddy.replace(
    "frame-src https://www.youtube-nocookie.com;",
    "frame-src https://www.youtube.com;",
  );
  assert.notEqual(weakAppCaddy, prodCaddy);
  const weakAppRes = verifyCaddySecurityHeaders(weakAppCaddy, { requireTlsAndHsts: true });
  assert.equal(weakAppRes.ok, false, "/app/* frame-src https://www.youtube.com must fail closed");

  // Negative (SEC-T3-04): placing -Server inside primary site-level header { Content-Security-Policy ... } triggers Caddy v2 auto-defer and MUST fail!
  const deferredServerCaddy = prodCaddy
    .replace(
      '\t\tPermissions-Policy "geolocation=(), microphone=(), camera=(), interest-cohort=()"\n\t}\n\theader -Server',
      '\t\tPermissions-Policy "geolocation=(), microphone=(), camera=(), interest-cohort=()"\n\t\t-Server\n\t}',
    );
  assert.notEqual(deferredServerCaddy, prodCaddy);
  const deferredRes = verifyCaddySecurityHeaders(deferredServerCaddy, { requireTlsAndHsts: true });
  assert.equal(
    deferredRes.ok,
    false,
    "Placing -Server inside site-level header { Content-Security-Policy ... } MUST fail closed (SEC-T3-04)",
  );
  assert.ok(
    deferredRes.errors.some((e) => e.includes("auto-defers") && e.includes("-server")),
    `Expected Caddy v2 auto-defer error, got: ${deferredRes.errors.join(" | ")}`,
  );
});

test("ADR-0006 §10.6 #5: allows img-src 'self' data: https: ONLY in Web Companion index.html & Caddy /app/*, rejecting root, /admin/*, media host & all other directives fail-closed", () => {
  const indexHtml = fs.readFileSync(
    path.join(REPO_ROOT, "apps", "client_flutter", "web", "index.html"),
    "utf8",
  );
  assert.ok(
    indexHtml.includes("img-src 'self' data: https:; connect-src 'self' wss:"),
    "index.html must include exact narrow img-src 'self' data: https:",
  );
  assert.equal(verifyStrictCsp(indexHtml).ok, true);

  const httpsImgCsp = VALID_WEB_CSP.replace("img-src 'self' data:", "img-src 'self' data: https:");

  // Positive: permitted ONLY when opted in for /app/* Web Companion
  assert.equal(
    verifyStrictCspValue(httpsImgCsp, { allowYoutubeNoCookieFrame: true }).ok,
    true,
  );
  assert.equal(
    verifyStrictCspValue(httpsImgCsp, { allowHttpsImages: true }).ok,
    true,
  );

  // Negative: default & non-/app/* contexts MUST reject https: in img-src!
  assert.equal(
    verifyStrictCspValue(httpsImgCsp).ok,
    false,
    "default verifyStrictCspValue MUST fail closed on img-src https:",
  );
  assert.equal(
    verifyStrictCspValue(httpsImgCsp, { allowYoutubeNoCookieFrame: false, allowHttpsImages: false }).ok,
    false,
    "allowHttpsImages=false MUST fail closed on img-src https:",
  );

  // Negative: https: in ANY non-img-src directive (script-src, connect-src, style-src, frame-src, media-src, font-src) MUST fail closed even inside /app/*!
  for (const badDirective of [
    "script-src 'self' 'wasm-unsafe-eval' https:",
    "connect-src 'self' wss: https:",
    "style-src 'self' https:",
    "frame-src https:",
    "media-src 'self' https:",
    "font-src 'self' https:",
  ]) {
    const dirName = badDirective.split(/\s+/)[0];
    const baseParts = httpsImgCsp
      .split(";")
      .map((p) => p.trim())
      .filter((p) => !p.startsWith(`${dirName} `) && p !== dirName);
    const mutated = [...baseParts, badDirective].join("; ");
    const res = verifyStrictCsp(htmlWithCsp(mutated));
    assert.equal(res.ok, false, `Expected "${badDirective}" to fail closed inside /app/*`);
  }

  // Negative: Caddy site-level (root) CSP MUST NOT allow img-src https:!
  const prodCaddy = fs.readFileSync(path.join(REPO_ROOT, "infra", "caddy", "Caddyfile"), "utf8");
  const rootHttpsImgCaddy = prodCaddy.replace(
    'Content-Security-Policy "default-src \'self\'; script-src \'self\' \'wasm-unsafe-eval\'; style-src \'self\'; img-src \'self\' data:; connect-src \'self\' wss:; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'"',
    'Content-Security-Policy "default-src \'self\'; script-src \'self\' \'wasm-unsafe-eval\'; style-src \'self\'; img-src \'self\' data: https:; connect-src \'self\' wss:; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'"',
  );
  assert.notEqual(rootHttpsImgCaddy, prodCaddy);
  const rootRes = verifyCaddySecurityHeaders(rootHttpsImgCaddy, { requireTlsAndHsts: true });
  assert.equal(rootRes.ok, false, "Root Caddy CSP must NOT allow img-src https:");
  assert.ok(
    rootRes.errors.some((e) => e.toLowerCase().includes("https")),
    `Expected root https rejection, got: ${rootRes.errors.join(" | ")}`,
  );

  // Negative: /admin/* scoped Caddy CSP MUST NOT allow img-src https:!
  const adminHttpsImgCaddy = prodCaddy.replace(
    "handle_path /app/* {",
    'handle_path /admin/* {\n\t\theader Content-Security-Policy "default-src \'self\'; script-src \'self\' \'wasm-unsafe-eval\'; style-src \'self\'; img-src \'self\' data: https:; connect-src \'self\' wss:; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'"\n\t}\n\thandle_path /app/* {',
  );
  const adminRes = verifyCaddySecurityHeaders(adminHttpsImgCaddy, { requireTlsAndHsts: true });
  assert.equal(adminRes.ok, false, "/admin/* Caddy CSP must NOT allow img-src https:");

  // Negative: isolated Blossom media host MUST remain strictly default-src 'none'; sandbox!
  const mediaHttpsImgCaddy = prodCaddy.replace(
    'Content-Security-Policy "default-src \'none\'; sandbox"',
    'Content-Security-Policy "default-src \'none\'; img-src https:; sandbox"',
  );
  assert.notEqual(mediaHttpsImgCaddy, prodCaddy);
  const mediaRes = verifyCaddySecurityHeaders(mediaHttpsImgCaddy, { requireTlsAndHsts: true });
  assert.equal(mediaRes.ok, false, "Isolated media host CSP must remain default-src 'none'; sandbox");
});

test("SEC-SE-04: verifyAdminWebBundle enforces SHA-384 SRI, strict /admin/* CSP, 0 inline scripts/styles/handlers, 0 DOM-XSS sinks, and 0 browser storage APIs", () => {
  const VALID_ADMIN_CSP =
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

  const sha384 = (text) =>
    `sha384-${crypto.createHash("sha384").update(Buffer.from(text, "utf8")).digest("base64")}`;

  function createAdminFixture({
    cssBody = "body { margin: 0; }\n",
    jsBody = "export function init() { return true; }\n",
    csp = VALID_ADMIN_CSP,
    cssSriOverride = null,
    jsSriOverride = null,
    extraHeadHtml = "",
    extraBodyHtml = "",
  } = {}) {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pca-admin-sri-"));
    const adminDir = path.join(tmpRoot, "apps", "admin_web");
    fs.mkdirSync(path.join(adminDir, "styles"), { recursive: true });
    fs.mkdirSync(path.join(adminDir, "js"), { recursive: true });
    fs.writeFileSync(path.join(adminDir, "styles", "admin.css"), cssBody, "utf8");
    fs.writeFileSync(path.join(adminDir, "js", "app.js"), jsBody, "utf8");

    const cssSri = cssSriOverride ?? sha384(cssBody);
    const jsSri = jsSriOverride ?? sha384(jsBody);

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="${csp}">
  <meta name="referrer" content="no-referrer">
  <link rel="stylesheet" href="styles/admin.css" integrity="${cssSri}" crossorigin="anonymous">
  <script defer src="js/app.js" integrity="${jsSri}" crossorigin="anonymous"></script>
  ${extraHeadHtml}
</head>
<body>
  <div id="app-root"></div>
  ${extraBodyHtml}
</body>
</html>`;
    fs.writeFileSync(path.join(adminDir, "index.html"), html, "utf8");
    return tmpRoot;
  }

  const cleanupDirs = [];
  try {
    // 1. Clean valid bundle passes
    const goodRoot = createAdminFixture();
    cleanupDirs.push(goodRoot);
    const goodRes = verifyAdminWebBundle(goodRoot);
    assert.equal(goodRes.ok, true, `Expected clean admin fixture to pass, got: ${goodRes.errors.join(" | ")}`);
    assert.equal(goodRes.verifiedStylesheets.length, 1);
    assert.equal(goodRes.verifiedScripts.length, 1);

    // 2. Negative: mutated script SHA-384 SRI digest fails closed
    const badJsSriRoot = createAdminFixture({ jsSriOverride: sha384("tampered") });
    cleanupDirs.push(badJsSriRoot);
    const badJsSriRes = verifyAdminWebBundle(badJsSriRoot);
    assert.equal(badJsSriRes.ok, false, "Mutated script SRI digest MUST fail closed");
    assert.ok(badJsSriRes.errors.some((e) => e.includes("SHA-384 SRI mismatch")));

    // 3. Negative: mutated stylesheet SHA-384 SRI digest fails closed
    const badCssSriRoot = createAdminFixture({ cssSriOverride: sha384("tampered") });
    cleanupDirs.push(badCssSriRoot);
    const badCssSriRes = verifyAdminWebBundle(badCssSriRoot);
    assert.equal(badCssSriRes.ok, false, "Mutated stylesheet SRI digest MUST fail closed");
    assert.ok(badCssSriRes.errors.some((e) => e.includes("SHA-384 SRI mismatch")));

    // 4. Negative: DOM-XSS sink `innerHTML` in JS fails closed
    const xssRoot = createAdminFixture({ jsBody: "document.body.innerHTML = '<b>x</b>';\n" });
    cleanupDirs.push(xssRoot);
    const xssRes = verifyAdminWebBundle(xssRoot);
    assert.equal(xssRes.ok, false, "DOM-XSS innerHTML sink MUST fail closed");
    assert.ok(xssRes.errors.some((e) => e.includes("innerHTML")));

    // 5. Negative: browser storage `localStorage` in JS fails closed
    const storageRoot = createAdminFixture({ jsBody: "window.localStorage.setItem('tok', 'adm_1');\n" });
    cleanupDirs.push(storageRoot);
    const storageRes = verifyAdminWebBundle(storageRoot);
    assert.equal(storageRes.ok, false, "localStorage usage MUST fail closed");
    assert.ok(storageRes.errors.some((e) => e.includes("localStorage")));

    // 6. Negative: `'wasm-unsafe-eval'` in Admin CSP fails closed
    const wasmCspRoot = createAdminFixture({
      csp: VALID_ADMIN_CSP.replace("script-src 'self'", "script-src 'self' 'wasm-unsafe-eval'"),
    });
    cleanupDirs.push(wasmCspRoot);
    const wasmCspRes = verifyAdminWebBundle(wasmCspRoot);
    assert.equal(wasmCspRes.ok, false, "'wasm-unsafe-eval' in Admin CSP MUST fail closed");

    // 7. Negative: inline `<style>` and inline `onclick=` fail closed
    const inlineRoot = createAdminFixture({
      extraHeadHtml: "<style>body{color:red}</style>",
      extraBodyHtml: '<button onclick="init()">Go</button>',
    });
    cleanupDirs.push(inlineRoot);
    const inlineRes = verifyAdminWebBundle(inlineRoot);
    assert.equal(inlineRes.ok, false, "Inline <style> and onclick= MUST fail closed");
    assert.ok(inlineRes.errors.some((e) => e.includes("<style>")));
    assert.ok(inlineRes.errors.some((e) => e.includes("onclick=")));
  } finally {
    for (const dir of cleanupDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("NB-R2-02: live tracked apps/admin_web bundle passes verifyAdminWebBundle(REPO_ROOT)", () => {
  const res = verifyAdminWebBundle(REPO_ROOT);
  assert.equal(
    res.ok,
    true,
    `Expected tracked apps/admin_web bundle to pass verifyAdminWebBundle: ${res.errors.join(" | ")}`,
  );
  assert.deepEqual(res.errors, []);
});

test("ADR-0006 §14.1: stampOrVerifyAdminWebSri fails closed on CRLF (\\r\\n) in .css, .js, or index.html (both stamp and --verify-only)", () => {
  const sha384 = (text) =>
    `sha384-${crypto.createHash("sha384").update(Buffer.from(text, "utf8")).digest("base64")}`;

  function createSriFixture({
    cssBody = "body { margin: 0; }\n",
    jsBody = "export function init() { return true; }\n",
    htmlEol = "\n",
  } = {}) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pca-admin-crlf-"));
    fs.mkdirSync(path.join(tmpDir, "styles"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "js"), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, "styles", "admin.css"), Buffer.from(cssBody, "utf8"));
    fs.writeFileSync(path.join(tmpDir, "js", "app.js"), Buffer.from(jsBody, "utf8"));

    const cssSri = sha384(cssBody);
    const jsSri = sha384(jsBody);
    const html = [
      "<!DOCTYPE html>",
      '<html lang="en">',
      "<head>",
      '  <meta charset="utf-8">',
      `  <link rel="stylesheet" href="styles/admin.css" integrity="${cssSri}" crossorigin="anonymous">`,
      `  <script defer src="js/app.js" integrity="${jsSri}" crossorigin="anonymous"></script>`,
      "</head>",
      "<body></body>",
      "</html>",
      "",
    ].join(htmlEol);
    fs.writeFileSync(path.join(tmpDir, "index.html"), Buffer.from(html, "utf8"));
    return tmpDir;
  }

  const cleanupDirs = [];
  try {
    // 1. Clean LF bundle passes both verify-only and stamp modes
    const okDir = createSriFixture();
    cleanupDirs.push(okDir);
    const okVerify = stampOrVerifyAdminWebSri(okDir, { verifyOnly: true });
    assert.equal(okVerify.ok, true, `Expected LF fixture to pass verify-only: ${okVerify.errors.join(" | ")}`);
    const okStamp = stampOrVerifyAdminWebSri(okDir, { verifyOnly: false });
    assert.equal(okStamp.ok, true, `Expected LF fixture to pass stamp: ${okStamp.errors.join(" | ")}`);

    // 2. Negative: CRLF in stylesheet fails closed even when SRI matches CRLF bytes
    const crlfCssDir = createSriFixture({ cssBody: "body { margin: 0; }\r\n" });
    cleanupDirs.push(crlfCssDir);
    for (const verifyOnly of [true, false]) {
      const res = stampOrVerifyAdminWebSri(crlfCssDir, { verifyOnly });
      assert.equal(res.ok, false, `CRLF stylesheet MUST fail closed (verifyOnly=${verifyOnly})`);
      assert.equal(res.stamped, false);
      assert.ok(
        res.errors.some((e) => e.includes("CRLF") && e.includes("styles/admin.css")),
        `Expected CRLF error naming styles/admin.css, got: ${res.errors.join(" | ")}`,
      );
    }

    // 3. Negative: CRLF in JS asset fails closed in both modes
    const crlfJsDir = createSriFixture({ jsBody: "export function init() {\r\n  return true;\r\n}\r\n" });
    cleanupDirs.push(crlfJsDir);
    for (const verifyOnly of [true, false]) {
      const res = stampOrVerifyAdminWebSri(crlfJsDir, { verifyOnly });
      assert.equal(res.ok, false, `CRLF JS asset MUST fail closed (verifyOnly=${verifyOnly})`);
      assert.equal(res.stamped, false);
      assert.ok(
        res.errors.some((e) => e.includes("CRLF") && e.includes("js/app.js")),
        `Expected CRLF error naming js/app.js, got: ${res.errors.join(" | ")}`,
      );
    }

    // 4. Negative: CRLF in index.html fails closed in both modes
    const crlfHtmlDir = createSriFixture({ htmlEol: "\r\n" });
    cleanupDirs.push(crlfHtmlDir);
    for (const verifyOnly of [true, false]) {
      const res = stampOrVerifyAdminWebSri(crlfHtmlDir, { verifyOnly });
      assert.equal(res.ok, false, `CRLF index.html MUST fail closed (verifyOnly=${verifyOnly})`);
      assert.equal(res.stamped, false);
      assert.ok(
        res.errors.some((e) => e.includes("CRLF") && e.includes("index.html")),
        `Expected CRLF error naming index.html, got: ${res.errors.join(" | ")}`,
      );
    }
  } finally {
    for (const dir of cleanupDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});
