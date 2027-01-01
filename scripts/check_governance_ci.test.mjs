import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { checkNeutralKijijiHygiene } from "./check_governance_ci.mjs";

function writeRel(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, "utf8");
}

function createCleanNeutralFixture() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pca-neg19-test-"));
  writeRel(
    tmp,
    "apps/client_flutter/lib/main.dart",
    "const String appTitle = 'Kijiji';\n",
  );
  writeRel(
    tmp,
    "apps/client_flutter/web/index.html",
    "<!DOCTYPE html><html><head><title>Kijiji — Sovereign Community Companion</title></head><body></body></html>\n",
  );
  writeRel(
    tmp,
    "apps/client_flutter/android/app/build.gradle.kts",
    [
      "android {",
      '    namespace = "org.kijiji.community"',
      "    defaultConfig {",
      '        applicationId = "org.kijiji.community"',
      "    }",
      "}",
    ].join("\n"),
  );
  writeRel(
    tmp,
    "apps/client_flutter/android/app/src/main/AndroidManifest.xml",
    [
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android">',
      '    <uses-permission android:name="android.permission.INTERNET" />',
      '    <application android:label="Kijiji" android:allowBackup="false"></application>',
      "</manifest>",
    ].join("\n"),
  );
  writeRel(
    tmp,
    "apps/client_flutter/android/app/src/main/kotlin/org/kijiji/community/MainActivity.kt",
    "package org.kijiji.community\nclass MainActivity\n",
  );
  writeRel(
    tmp,
    "crates/app-runtime/src/lib.rs",
    'const DEFAULT_COMMUNITY_NAME: &str = "Kijiji Community";\n',
  );
  writeRel(
    tmp,
    "infra/compose/.env.byor.example",
    'PCA_COMMUNITY_SLUG=kijiji-community\nPCA_COMMUNITY_NAME="Kijiji Community"\n',
  );
  writeRel(
    tmp,
    "infra/compose/.env.postgres-observability.example",
    'PCA_COMMUNITY_SLUG=kijiji-community\nPCA_COMMUNITY_NAME="Kijiji Community"\n',
  );
  writeRel(
    tmp,
    "crates/core-types/src/constants.rs",
    'pub const DEFAULT_FALLBACK_LNURL_DOMAIN: &str = "rindingvijk.com";\n',
  );
  return tmp;
}

test("NEG-19: checkNeutralKijijiHygiene passes on clean neutral Kijiji runtime fixture", () => {
  const tmp = createCleanNeutralFixture();
  try {
    const res = checkNeutralKijijiHygiene(tmp);
    assert.equal(res.ok, true, res.errors.join("\n"));
    assert.equal(res.errors.length, 0);
    assert.equal(res.scannedFiles, 9);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("NEG-19: rejects hardcoded pilot branding, legacy symbols, and legacy package IDs across neutral paths", () => {
  const cases = [
    ["apps/client_flutter/lib/presentation/theme.dart", "class BitcoinBabiesTokens {}", "BitcoinBabiesTokens"],
    ["apps/client_flutter/lib/presentation/theme.dart", "ThemeData buildBitcoinBabiesTheme() => ThemeData();", "buildBitcoinBabiesTheme"],
    ["apps/client_flutter/lib/main.dart", "const title = 'Bitcoin Babies';", "Bitcoin Babies"],
    ["apps/client_flutter/web/index.html", "<title>Bitcoin Babies — Companion</title>", "Bitcoin Babies"],
    ["apps/client_flutter/android/app/src/main/kotlin/org/kijiji/community/MainActivity.kt", 'const val CH = "org.bitcoinbabies.community/sec"', "org.bitcoinbabies.community"],
    ["crates/app-runtime/src/lib.rs", 'const RELAY: &str = "wss://kimbo.bitcoinbabies.org";', "bitcoinbabies.org"],
    ["infra/compose/.env.byor.example", 'PCA_COMMUNITY_SLUG=bitcoin-babies-pilot\n', "Bitcoin Babies"],
    ["infra/compose/.env.postgres-observability.example", 'PCA_COMMUNITY_NAME="Bitcoin Babies Community"\n', "Bitcoin Babies"],
  ];

  for (const [rel, content, expectedToken] of cases) {
    const tmp = createCleanNeutralFixture();
    try {
      writeRel(tmp, rel, content);
      const res = checkNeutralKijijiHygiene(tmp);
      assert.equal(res.ok, false, `Expected NEG-19 failure for ${rel}`);
      assert.ok(
        res.errors.some((e) => e.includes(rel) && e.toLowerCase().includes(expectedToken.toLowerCase())),
        `Expected error referencing ${rel} and ${expectedToken}, got: ${res.errors.join(" | ")}`,
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("NEG-19: rejects wrong AndroidManifest label, commented label bypass, and BLUETOOTH_SCAN / GPS permissions", () => {
  for (const badManifest of [
    '<manifest><application android:label="WrongApp" /></manifest>',
    '<manifest><!-- android:label="Kijiji" --><application android:label="Other" /></manifest>',
    '<manifest><uses-permission android:name="android.permission.BLUETOOTH_SCAN" /><application android:label="Kijiji" /></manifest>',
    '<manifest><uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" /><application android:label="Kijiji" /></manifest>',
    '<manifest><uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION" /><application android:label="Kijiji" /></manifest>',
  ]) {
    const tmp = createCleanNeutralFixture();
    try {
      writeRel(tmp, "apps/client_flutter/android/app/src/main/AndroidManifest.xml", badManifest);
      const res = checkNeutralKijijiHygiene(tmp);
      assert.equal(res.ok, false, `Expected failure for manifest: ${badManifest}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("NEG-19: rejects placeholder kijiji.app fallback LNURL domain and personal domain in Android Gradle", () => {
  const tmp1 = createCleanNeutralFixture();
  try {
    writeRel(
      tmp1,
      "crates/core-types/src/constants.rs",
      'pub const DEFAULT_FALLBACK_LNURL_DOMAIN: &str = "kijiji.app";\n',
    );
    const res1 = checkNeutralKijijiHygiene(tmp1);
    assert.equal(res1.ok, false);
    assert.ok(res1.errors.some((e) => e.includes("kijiji.app")));
  } finally {
    fs.rmSync(tmp1, { recursive: true, force: true });
  }

  const tmp2 = createCleanNeutralFixture();
  try {
    writeRel(
      tmp2,
      "apps/client_flutter/android/app/build.gradle.kts",
      'android {\n  namespace = "com.rindingvijk.kijiji"\n  defaultConfig {\n    applicationId = "com.rindingvijk.kijiji"\n  }\n}\n',
    );
    const res2 = checkNeutralKijijiHygiene(tmp2);
    assert.equal(res2.ok, false);
    assert.ok(res2.errors.some((e) => e.includes("org.kijiji.community")));
    assert.ok(res2.errors.some((e) => e.includes("rindingvijk")));
  } finally {
    fs.rmSync(tmp2, { recursive: true, force: true });
  }
});
