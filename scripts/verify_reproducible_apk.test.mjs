import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { REQUIRED_PROD_EXPORTS, FORBIDDEN_TEST_EXPORTS } from "./check_prod_ffi_exports.mjs";
import {
  ALLOWED_ANDROID_PERMISSIONS,
  ALLOWED_FLUTTER_COMPILE_ONLY_PLAY_STUBS,
  MAX_APK_BYTES,
  MAX_SPARK_APK_BYTES,
  REQUIRED_FOSS_ANDROID_GRADLE_DEPS,
  assertKeylessFossEnvironment,
  auditApkBuffer,
  auditApkEntries,
  auditApkFile,
  auditNoCiSigningKeys,
  compareBuildDigests,
  extractZipEntryBuffer,
  parseDexMetadata,
  parseZipCentralDirectory,
  scanDexBufferForForbiddenClasses,
  stripKotlinGradleComments,
  stripXmlComments,
  verifyTwoDirs,
} from "./verify_reproducible_apk.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function encodeUleb128(value) {
  const bytes = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    bytes.push(b);
  } while (v !== 0);
  return Buffer.from(bytes);
}

/**
 * Builds a genuine minimal valid Android DEX 035 binary with proper 112-byte header,
 * `endian_tag = 0x12345678`, `string_ids`, `type_ids`, and `class_defs` tables.
 */
function buildSyntheticDexBuffer({
  definedClasses = ["Lorg/kijiji/community/MainActivity;"],
  externalTypes = [],
  extraStrings = [],
  endianTag = 0x12345678,
  fileSizeOverride = null,
} = {}) {
  const allTypes = [...new Set([...definedClasses, ...externalTypes])];
  const allStrings = [...new Set([...allTypes, ...extraStrings])];

  const stringIndex = new Map(allStrings.map((s, idx) => [s, idx]));
  const typeIndex = new Map(allTypes.map((t, idx) => [t, idx]));

  const headerSize = 112;
  const stringIdsOff = headerSize;
  const stringIdsBytes = allStrings.length * 4;
  const typeIdsOff = stringIdsOff + stringIdsBytes;
  const typeIdsBytes = allTypes.length * 4;
  const classDefsOff = typeIdsOff + typeIdsBytes;
  const classDefsBytes = definedClasses.length * 32;
  const dataStart = classDefsOff + classDefsBytes;

  const stringDataChunks = [];
  const stringDataOffsets = [];
  let curOff = dataStart;
  for (const s of allStrings) {
    stringDataOffsets.push(curOff);
    const utf8 = Buffer.from(s, "utf8");
    const chunk = Buffer.concat([encodeUleb128(s.length), utf8, Buffer.from([0])]);
    stringDataChunks.push(chunk);
    curOff += chunk.length;
  }

  const totalSize = curOff;
  const buf = Buffer.alloc(totalSize);
  Buffer.from("dex\n035\0", "ascii").copy(buf, 0);
  buf.writeUInt32LE(fileSizeOverride ?? totalSize, 32); // file_size
  buf.writeUInt32LE(headerSize, 36); // header_size
  buf.writeUInt32LE(endianTag >>> 0, 40); // endian_tag
  buf.writeUInt32LE(allStrings.length, 56);
  buf.writeUInt32LE(allStrings.length > 0 ? stringIdsOff : 0, 60);
  buf.writeUInt32LE(allTypes.length, 64);
  buf.writeUInt32LE(allTypes.length > 0 ? typeIdsOff : 0, 68);
  buf.writeUInt32LE(definedClasses.length, 96);
  buf.writeUInt32LE(definedClasses.length > 0 ? classDefsOff : 0, 100);

  for (let i = 0; i < stringDataOffsets.length; i++) {
    buf.writeUInt32LE(stringDataOffsets[i], stringIdsOff + i * 4);
  }
  for (let i = 0; i < allTypes.length; i++) {
    buf.writeUInt32LE(stringIndex.get(allTypes[i]), typeIdsOff + i * 4);
  }
  for (let i = 0; i < definedClasses.length; i++) {
    buf.writeUInt32LE(typeIndex.get(definedClasses[i]), classDefsOff + i * 32);
  }
  let dataCursor = dataStart;
  for (const chunk of stringDataChunks) {
    chunk.copy(buf, dataCursor);
    dataCursor += chunk.length;
  }

  return buf;
}

/** Builds a minimal valid ELF64 (LE) buffer exporting the given global dynamic symbols. */
function buildSyntheticElf64Buffer(exportNames) {
  const strChunks = [Buffer.from([0])];
  let strCursor = 1;
  const syms = [{ nameOff: 0, binding: 0, visibility: 0, shndx: 0 }];
  for (const name of exportNames) {
    const raw = Buffer.concat([Buffer.from(name, "utf8"), Buffer.from([0])]);
    strChunks.push(raw);
    syms.push({ nameOff: strCursor, binding: 1, visibility: 0, shndx: 1 });
    strCursor += raw.length;
  }
  const dynstrBuf = Buffer.concat(strChunks);
  const symEntSize = 24;
  const dynsymBuf = Buffer.alloc(syms.length * symEntSize);
  for (let i = 0; i < syms.length; i++) {
    const off = i * symEntSize;
    dynsymBuf.writeUInt32LE(syms[i].nameOff, off);
    dynsymBuf[off + 4] = ((syms[i].binding & 0xf) << 4) | 2;
    dynsymBuf[off + 5] = syms[i].visibility & 0x3;
    dynsymBuf.writeUInt16LE(syms[i].shndx, off + 6);
  }
  const dynstrOff = 64;
  const dynsymOff = dynstrOff + dynstrBuf.length;
  const shdrOff = Math.ceil((dynsymOff + dynsymBuf.length) / 8) * 8;
  const sections = [
    { type: 0, off: 0, size: 0, link: 0, entsize: 0 },
    { type: 3, off: dynstrOff, size: dynstrBuf.length, link: 0, entsize: 0 },
    { type: 11, off: dynsymOff, size: dynsymBuf.length, link: 1, entsize: symEntSize },
  ];
  const buf = Buffer.alloc(shdrOff + sections.length * 64);
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1;
  buf.writeUInt16LE(3, 16);
  buf.writeUInt16LE(183, 18); // EM_AARCH64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(BigInt(shdrOff), 40);
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(sections.length, 60);
  dynstrBuf.copy(buf, dynstrOff);
  dynsymBuf.copy(buf, dynsymOff);
  for (let i = 0; i < sections.length; i++) {
    const s = sections[i];
    const off = shdrOff + i * 64;
    buf.writeUInt32LE(s.type, off + 4);
    buf.writeBigUInt64LE(BigInt(s.off), off + 24);
    buf.writeBigUInt64LE(BigInt(s.size), off + 32);
    buf.writeUInt32LE(s.link, off + 40);
    buf.writeBigUInt64LE(BigInt(s.entsize), off + 56);
  }
  return buf;
}

/** Builds a minimal valid ELF32 (LE) buffer exporting the given global dynamic symbols. */
function buildSyntheticElf32Buffer(exportNames) {
  const strChunks = [Buffer.from([0])];
  let strCursor = 1;
  const syms = [{ nameOff: 0, binding: 0, visibility: 0, shndx: 0 }];
  for (const name of exportNames) {
    const raw = Buffer.concat([Buffer.from(name, "utf8"), Buffer.from([0])]);
    strChunks.push(raw);
    syms.push({ nameOff: strCursor, binding: 1, visibility: 0, shndx: 1 });
    strCursor += raw.length;
  }
  const dynstrBuf = Buffer.concat(strChunks);
  const symEntSize = 16;
  const dynsymBuf = Buffer.alloc(syms.length * symEntSize);
  for (let i = 0; i < syms.length; i++) {
    const off = i * symEntSize;
    dynsymBuf.writeUInt32LE(syms[i].nameOff, off);
    dynsymBuf[off + 12] = ((syms[i].binding & 0xf) << 4) | 2;
    dynsymBuf[off + 13] = syms[i].visibility & 0x3;
    dynsymBuf.writeUInt16LE(syms[i].shndx, off + 14);
  }
  const dynstrOff = 52;
  const dynsymOff = dynstrOff + dynstrBuf.length;
  const shdrOff = Math.ceil((dynsymOff + dynsymBuf.length) / 4) * 4;
  const sections = [
    { type: 0, off: 0, size: 0, link: 0, entsize: 0 },
    { type: 3, off: dynstrOff, size: dynstrBuf.length, link: 0, entsize: 0 },
    { type: 11, off: dynsymOff, size: dynsymBuf.length, link: 1, entsize: symEntSize },
  ];
  const buf = Buffer.alloc(shdrOff + sections.length * 40);
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 1; // ELFCLASS32
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1;
  buf.writeUInt16LE(3, 16);
  buf.writeUInt16LE(40, 18); // EM_ARM
  buf.writeUInt32LE(1, 20);
  buf.writeUInt32LE(shdrOff, 32);
  buf.writeUInt16LE(52, 40);
  buf.writeUInt16LE(40, 46);
  buf.writeUInt16LE(sections.length, 48);
  dynstrBuf.copy(buf, dynstrOff);
  dynsymBuf.copy(buf, dynsymOff);
  for (let i = 0; i < sections.length; i++) {
    const s = sections[i];
    const off = shdrOff + i * 40;
    buf.writeUInt32LE(s.type, off + 4);
    buf.writeUInt32LE(s.off, off + 16);
    buf.writeUInt32LE(s.size, off + 20);
    buf.writeUInt32LE(s.link, off + 24);
    buf.writeUInt32LE(s.entsize, off + 36);
  }
  return buf;
}

/** Builds a valid ZIP/APK buffer supporting both ZIP_STORED (0) and ZIP_DEFLATED (8) entries. */
function buildSyntheticZipBuffer(fileSpecs, { injectApkSigBlock = false } = {}) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const { name, data = Buffer.from("synthetic"), deflate = false } of fileSpecs) {
    const nameBuf = Buffer.from(name, "utf8");
    const rawPayload = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const method = deflate ? 8 : 0;
    const storedPayload = deflate ? zlib.deflateRawSync(rawPayload) : rawPayload;

    const localHdr = Buffer.alloc(30);
    localHdr.writeUInt32LE(0x04034b50, 0);
    localHdr.writeUInt16LE(20, 4);
    localHdr.writeUInt16LE(0, 6);
    localHdr.writeUInt16LE(method, 8);
    localHdr.writeUInt16LE(0, 10);
    localHdr.writeUInt16LE(0x0021, 12);
    localHdr.writeUInt32LE(0, 14);
    localHdr.writeUInt32LE(storedPayload.length, 18);
    localHdr.writeUInt32LE(rawPayload.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28);

    localParts.push(localHdr, nameBuf, storedPayload);

    const cdHdr = Buffer.alloc(46);
    cdHdr.writeUInt32LE(0x02014b50, 0);
    cdHdr.writeUInt16LE(0x0314, 4);
    cdHdr.writeUInt16LE(20, 6);
    cdHdr.writeUInt16LE(0, 8);
    cdHdr.writeUInt16LE(method, 10);
    cdHdr.writeUInt16LE(0, 12);
    cdHdr.writeUInt16LE(0x0021, 14);
    cdHdr.writeUInt32LE(0, 16);
    cdHdr.writeUInt32LE(storedPayload.length, 20);
    cdHdr.writeUInt32LE(rawPayload.length, 24);
    cdHdr.writeUInt16LE(nameBuf.length, 28);
    cdHdr.writeUInt16LE(0, 30);
    cdHdr.writeUInt16LE(0, 32);
    cdHdr.writeUInt16LE(0, 34);
    cdHdr.writeUInt16LE(0, 36);
    cdHdr.writeUInt32LE(0o644 << 16, 38);
    cdHdr.writeUInt32LE(offset, 42);

    cdParts.push(cdHdr, nameBuf);
    offset += localHdr.length + nameBuf.length + storedPayload.length;
  }

  const parts = [...localParts];
  if (injectApkSigBlock) {
    const sigBlock = Buffer.concat([Buffer.alloc(16, 0xaa), Buffer.from("APK Sig Block 42", "ascii")]);
    parts.push(sigBlock);
    offset += sigBlock.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(fileSpecs.length, 8);
  eocd.writeUInt16LE(fileSpecs.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...parts, cdBuf, eocd]);
}

function cleanEntriesForAbi(abi, { deflateDex = false, dexBuf = null, soBuf = null } = {}) {
  const defaultSo =
    abi === "arm64-v8a"
      ? buildSyntheticElf64Buffer(REQUIRED_PROD_EXPORTS)
      : buildSyntheticElf32Buffer(REQUIRED_PROD_EXPORTS);
  return [
    { name: "AndroidManifest.xml", data: Buffer.from("manifest") },
    { name: "classes.dex", data: dexBuf ?? buildSyntheticDexBuffer(), deflate: deflateDex },
    { name: "resources.arsc", data: Buffer.from("arsc") },
    { name: `lib/${abi}/libapp.so`, data: Buffer.from("flutter-aot") },
    { name: `lib/${abi}/libapp_runtime.so`, data: soBuf ?? defaultSo },
    { name: "META-INF/com/android/build/gradle/app-metadata.properties", data: Buffer.from("meta") },
  ];
}

test("parseZipCentralDirectory & extractZipEntryBuffer parse stored/deflated entries, detect APK Sig Block 42, and reject corrupt buffers", () => {
  const buf = buildSyntheticZipBuffer(cleanEntriesForAbi("arm64-v8a", { deflateDex: true }));
  const parsed = parseZipCentralDirectory(buf);
  assert.equal(parsed.entries.length, 6);
  assert.equal(parsed.hasApkSigBlock, false);

  const dexEntry = parsed.entries.find((e) => e.name === "classes.dex");
  assert.equal(dexEntry.compressionMethod, 8);
  const extractedDex = extractZipEntryBuffer(buf, dexEntry, MAX_APK_BYTES);
  assert.equal(scanDexBufferForForbiddenClasses(extractedDex, "classes.dex").ok, true);

  const signedV2Buf = buildSyntheticZipBuffer(cleanEntriesForAbi("arm64-v8a"), {
    injectApkSigBlock: true,
  });
  assert.equal(parseZipCentralDirectory(signedV2Buf).hasApkSigBlock, true);
  assert.throws(() => parseZipCentralDirectory(Buffer.from("not-a-zip")), /truncated|EOCD/);
});

test("auditApkEntries accepts clean unsigned FOSS APK and rejects GMS/Firebase, signatures, missing .so, and >35MB", () => {
  for (const abi of ["arm64-v8a", "armeabi-v7a"]) {
    const ok = auditApkEntries(cleanEntriesForAbi(abi), abi, 12 * 1024 * 1024);
    assert.equal(ok.ok, true, ok.errors.join("; "));
  }

  for (const badEntry of [
    "com/google/android/gms/common/GoogleApiAvailability.class",
    "com/google/firebase/messaging/FirebaseMessaging.class",
    "firebase-messaging.properties",
    "play-services-base.properties",
    "assets/mlkit-barcode/model.bin",
    "assets/crashlytics-build.properties",
  ]) {
    const res = auditApkEntries([...cleanEntriesForAbi("arm64-v8a"), { name: badEntry }], "arm64-v8a", 1024);
    assert.equal(res.ok, false, `expected failure for ${badEntry}`);
  }

  for (const sigEntry of ["META-INF/CERT.RSA", "META-INF/CERT.SF", "META-INF/RELEASE.EC", "META-INF/KEY.DSA"]) {
    const res = auditApkEntries([...cleanEntriesForAbi("arm64-v8a"), { name: sigEntry }], "arm64-v8a", 1024);
    assert.equal(res.ok, false, `expected unsigned enforcement failure for ${sigEntry}`);
  }
  const signedV2 = auditApkEntries(cleanEntriesForAbi("arm64-v8a"), "arm64-v8a", 1024, {
    hasApkSigBlock: true,
  });
  assert.equal(signedV2.ok, false);
  assert.match(signedV2.errors[0], /APK Signing Block/);

  const missingRust = auditApkEntries(
    cleanEntriesForAbi("arm64-v8a").filter((e) => !e.name.endsWith("libapp_runtime.so")),
    "arm64-v8a",
    1024,
  );
  assert.equal(missingRust.ok, false);
  assert.match(missingRust.errors[0], /libapp_runtime\.so/);

  const oversized = auditApkEntries(cleanEntriesForAbi("armeabi-v7a"), "armeabi-v7a", MAX_APK_BYTES + 1);
  assert.equal(oversized.ok, false);
  assert.match(oversized.errors[0], /35 MB/);

  // Option B tiered Spark regtest/mainnet budget: accepts 46.5 MB (<= 50 MiB), fails closed on > 50 MiB
  assert.equal(MAX_SPARK_APK_BYTES, 50 * 1024 * 1024);
  const sparkWithinBudget = auditApkEntries(
    cleanEntriesForAbi("arm64-v8a"),
    "arm64-v8a",
    46_540_000,
    { maxApkBytes: MAX_SPARK_APK_BYTES },
  );
  assert.equal(sparkWithinBudget.ok, true, sparkWithinBudget.errors.join("; "));

  const sparkOversized = auditApkEntries(
    cleanEntriesForAbi("arm64-v8a"),
    "arm64-v8a",
    MAX_SPARK_APK_BYTES + 1,
    { maxApkBytes: MAX_SPARK_APK_BYTES },
  );
  assert.equal(sparkOversized.ok, false);
  assert.match(sparkOversized.errors[0], /50 MiB/);
});

test("SEC-P5S4D-01 Option A: auditApkBuffer enforces fail-closed DEX class_defs + exact 11-stub Set + ELF64/ELF32 exports", () => {
  const flutterStubDex = buildSyntheticDexBuffer({
    definedClasses: [
      "Lorg/kijiji/community/MainActivity;",
      "Lcom/google/common/util/concurrent/ListenableFuture;",
    ],
    externalTypes: [...ALLOWED_FLUTTER_COMPILE_ONLY_PLAY_STUBS],
  });
  assert.equal(parseDexMetadata(flutterStubDex, "classes.dex").definedClasses.length, 2);

  // (a) Clean stored & deflated DEX (with Flutter's 11 compileOnly external stubs and 0 Play class_defs) + ELF64/ELF32 PASS.
  for (const deflateDex of [false, true]) {
    const arm64 = buildSyntheticZipBuffer(
      cleanEntriesForAbi("arm64-v8a", { deflateDex, dexBuf: flutterStubDex }),
    );
    const res64 = auditApkBuffer(arm64, "arm64-v8a", "arm64-clean");
    assert.equal(res64.ok, true, res64.errors.join("; "));
    assert.equal(res64.dexCount, 1);
    assert.equal(res64.elfFormat, "ELF64");

    const arm32 = buildSyntheticZipBuffer(
      cleanEntriesForAbi("armeabi-v7a", { deflateDex, dexBuf: flutterStubDex }),
    );
    const res32 = auditApkBuffer(arm32, "armeabi-v7a", "arm32-clean");
    assert.equal(res32.ok, true, res32.errors.join("; "));
    assert.equal(res32.elfFormat, "ELF32");
  }

  // (b) A Play Core class DEFINED in class_defs (even one of the 11 Flutter stub names!) FAILS CLOSED!
  const definedPlayDex = buildSyntheticDexBuffer({
    definedClasses: [
      "Lorg/kijiji/community/MainActivity;",
      "Lcom/google/android/play/core/splitinstall/SplitInstallManager;",
    ],
  });
  const resDefinedPlay = auditApkBuffer(
    buildSyntheticZipBuffer(cleanEntriesForAbi("arm64-v8a", { deflateDex: true, dexBuf: definedPlayDex })),
    "arm64-v8a",
    "defined-play",
  );
  assert.equal(resDefinedPlay.ok, false);
  assert.ok(resDefinedPlay.errors.some((e) => e.includes("DEFINED (bundled)")));

  // (c) An un-allowlisted Play Core descriptor in type_ids/string_ids (and unterminated Play descriptor) FAILS CLOSED!
  const unallowlistedPlayDex = buildSyntheticDexBuffer({
    externalTypes: ["Lcom/google/android/play/core/integrity/IntegrityManager;"],
  });
  const resUnallowlistedPlay = auditApkBuffer(
    buildSyntheticZipBuffer(cleanEntriesForAbi("arm64-v8a", { dexBuf: unallowlistedPlayDex })),
    "arm64-v8a",
    "integrity-play",
  );
  assert.equal(resUnallowlistedPlay.ok, false);
  assert.ok(resUnallowlistedPlay.errors.some((e) => e.includes("Un-allowlisted Play bytecode descriptor")));

  const unterminatedPlayDex = buildSyntheticDexBuffer({
    extraStrings: ["Lcom/google/android/play/core/billing/NoSemicolon"],
  });
  const resUnterm = scanDexBufferForForbiddenClasses(unterminatedPlayDex, "classes.dex");
  assert.equal(resUnterm.ok, false);
  assert.ok(resUnterm.errors.some((e) => e.includes("Malformed or unterminated Play descriptor")));

  // (d) Both ZIP_STORED and ZIP_DEFLATED DEX containing GMS or MLKit descriptors FAIL CLOSED even when ZIP names are clean!
  for (const deflateDex of [false, true]) {
    for (const badDesc of [
      "Lcom/google/android/gms/common/GoogleApiAvailability;",
      "Lcom/google/mlkit/vision/barcode/BarcodeScanner;",
    ]) {
      const poisonDex = buildSyntheticDexBuffer({
        externalTypes: [badDesc],
      });
      const apkBuf = buildSyntheticZipBuffer(
        cleanEntriesForAbi("arm64-v8a", { deflateDex, dexBuf: poisonDex }),
      );
      const res = auditApkBuffer(apkBuf, "arm64-v8a", `poison-${deflateDex}`);
      assert.equal(res.ok, false, `expected DEX scan failure for ${badDesc} (deflate=${deflateDex})`);
      assert.ok(res.errors.some((e) => e.includes("Forbidden proprietary Android bytecode descriptor")));
    }
  }

  // (e) Embedded libapp_runtime.so leaking a test-ffi-harness export or wrong ELF width FAILS CLOSED!
  const leakedSo = buildSyntheticElf64Buffer([...REQUIRED_PROD_EXPORTS, FORBIDDEN_TEST_EXPORTS[0]]);
  const resLeak = auditApkBuffer(
    buildSyntheticZipBuffer(cleanEntriesForAbi("arm64-v8a", { soBuf: leakedSo })),
    "arm64-v8a",
    "leaked-ffi",
  );
  assert.equal(resLeak.ok, false);
  assert.ok(resLeak.errors.some((e) => e.includes("ELF export audit failed")));

  const wrongWidthSo = buildSyntheticElf32Buffer(REQUIRED_PROD_EXPORTS);
  const resWrongWidth = auditApkBuffer(
    buildSyntheticZipBuffer(cleanEntriesForAbi("arm64-v8a", { soBuf: wrongWidthSo })),
    "arm64-v8a",
    "wrong-width",
  );
  assert.equal(resWrongWidth.ok, false);
  assert.ok(resWrongWidth.errors.some((e) => e.includes("ELF architecture mismatch")));

  // (f) Truncated/corrupt DEX header (bad endian_tag or file_size > buffer) FAILS CLOSED!
  const badEndianDex = buildSyntheticDexBuffer({ endianTag: 0x78563412 });
  assert.equal(scanDexBufferForForbiddenClasses(badEndianDex, "bad-endian.dex").ok, false);

  const badSizeDex = buildSyntheticDexBuffer({ fileSizeOverride: 999_999 });
  assert.equal(scanDexBufferForForbiddenClasses(badSizeDex, "bad-size.dex").ok, false);

  const truncatedDex = Buffer.from("dex\n035\0short", "ascii");
  assert.equal(scanDexBufferForForbiddenClasses(truncatedDex, "trunc.dex").ok, false);
});

test("compareBuildDigests, auditApkFile & verifyTwoDirs enforce bit-for-bit APK + SHA256SUMS.unsigned.txt parity", () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pca-repro-test-"));
  try {
    const dirA = path.join(tmpRoot, "a");
    const dirB = path.join(tmpRoot, "b");
    fs.mkdirSync(dirA);
    fs.mkdirSync(dirB);

    const arm64Buf = buildSyntheticZipBuffer(cleanEntriesForAbi("arm64-v8a", { deflateDex: true }));
    const arm32Buf = buildSyntheticZipBuffer(cleanEntriesForAbi("armeabi-v7a", { deflateDex: true }));

    fs.writeFileSync(path.join(dirA, "foss-arm64-v8a-unsigned.apk"), arm64Buf);
    fs.writeFileSync(path.join(dirB, "foss-arm64-v8a-unsigned.apk"), arm64Buf);
    fs.writeFileSync(path.join(dirA, "foss-armeabi-v7a-unsigned.apk"), arm32Buf);
    fs.writeFileSync(path.join(dirB, "foss-armeabi-v7a-unsigned.apk"), arm32Buf);
    fs.writeFileSync(path.join(dirA, "SHA256SUMS.unsigned.txt"), "aaaa  foss-arm64-v8a-unsigned.apk\n");
    fs.writeFileSync(path.join(dirB, "SHA256SUMS.unsigned.txt"), "aaaa  foss-arm64-v8a-unsigned.apk\n");

    const passCmp = compareBuildDigests(dirA, dirB);
    assert.equal(passCmp.ok, true, passCmp.errors.join("; "));
    assert.equal(auditApkFile(path.join(dirA, "foss-arm64-v8a-unsigned.apk"), "arm64-v8a").ok, true);
    assert.equal(auditApkFile(path.join(dirA, "foss-armeabi-v7a-unsigned.apk"), "armeabi-v7a").ok, true);

    const passDirs = verifyTwoDirs(REPO_ROOT, dirA, dirB, { requireManifest: true });
    assert.equal(passDirs.ok, true, passDirs.errors.join("\n"));
    assert.equal(passDirs.manifestVerified, true);

    // Mismatched SHA256SUMS.unsigned.txt fails closed in verifyTwoDirs!
    fs.writeFileSync(path.join(dirB, "SHA256SUMS.unsigned.txt"), "bbbb  foss-arm64-v8a-unsigned.apk\n");
    const badManifest = verifyTwoDirs(REPO_ROOT, dirA, dirB);
    assert.equal(badManifest.ok, false);
    assert.ok(badManifest.errors.some((e) => e.includes("SHA256SUMS.unsigned.txt differs")));

    // 1-byte APK tamper in build B fails closed!
    const tampered = Buffer.from(arm64Buf);
    tampered[tampered.length - 1] ^= 0x01;
    fs.writeFileSync(path.join(dirB, "foss-arm64-v8a-unsigned.apk"), tampered);
    const failCmp = compareBuildDigests(dirA, dirB);
    assert.equal(failCmp.ok, false);
    assert.match(failCmp.errors[0], /REPRODUCIBILITY FAILURE/);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("SEC-P5S4D-04: auditNoCiSigningKeys passes on real workspace and rejects .pk8, commented signingConfig=null, signingConfigs[\"debug\"], create(), secrets, unpinned FROM & GPS", () => {
  const realAudit = auditNoCiSigningKeys(REPO_ROOT);
  assert.equal(realAudit.ok, true, realAudit.errors.join("\n"));

  assert.equal(
    stripKotlinGradleComments("// signingConfig = null\n/* signingConfig = null */\nval x = 1").includes(
      "signingConfig",
    ),
    false,
  );

  const fakeRepo = fs.mkdtempSync(path.join(os.tmpdir(), "pca-repro-sec-"));
  try {
    fs.mkdirSync(path.join(fakeRepo, ".ci", "reproducible-apk"), { recursive: true });
    fs.mkdirSync(path.join(fakeRepo, "apps", "client_flutter", "android", "app", "src", "main"), {
      recursive: true,
    });
    fs.mkdirSync(path.join(fakeRepo, "apps", "client_flutter", "android", "gradle", "wrapper"), {
      recursive: true,
    });

    fs.writeFileSync(path.join(fakeRepo, "apps", "client_flutter", "android", "release.pk8"), "bad");
    fs.writeFileSync(
      path.join(fakeRepo, "apps", "client_flutter", "android", "app", "build.gradle.kts"),
      [
        "// signingConfig = null",
        "/* includeInApk = false; includeInBundle = false */",
        'signingConfigs.create("release") { storePassword = "x" }',
        'signingConfig = signingConfigs["debug"]',
        'implementation("com.google.mlkit:barcode-scanning:17.2.0")',
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(fakeRepo, "apps", "client_flutter", "android", "gradle", "wrapper", "gradle-wrapper.properties"),
      "distributionUrl=https://example/gradle.zip\n",
    );
    fs.writeFileSync(
      path.join(fakeRepo, "apps", "client_flutter", "android", "app", "src", "main", "AndroidManifest.xml"),
      [
        "<manifest>",
        '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />',
        '  <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />',
        '  <uses-feature android:name="android.hardware.camera" android:required="true" />',
        '  <!-- <uses-feature android:name="android.hardware.camera" android:required="false" /> -->',
        '  <application><activity android:name=".security.QrScannerActivity" android:exported="true" /></application>',
        "</manifest>",
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(fakeRepo, ".ci", "reproducible-apk", "Dockerfile"),
      "FROM rust:latest\nENV KEY=${{ secrets.SIGNING_KEY }}\n",
    );

    const bad = auditNoCiSigningKeys(fakeRepo);
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.some((e) => e.includes("release.pk8")));
    assert.ok(bad.errors.some((e) => e.includes("signing password")));
    assert.ok(bad.errors.some((e) => e.includes("debug signingConfig")));
    assert.ok(bad.errors.some((e) => e.includes("signingConfigs.create")));
    assert.ok(bad.errors.some((e) => e.includes("uncommented signingConfig = null")));
    assert.ok(bad.errors.some((e) => e.includes("dependenciesInfo")));
    assert.ok(bad.errors.some((e) => e.includes("secrets.*")));
    assert.ok(bad.errors.some((e) => e.includes("Zero-GPS")));
    assert.ok(bad.errors.some((e) => e.includes("positive 3-permission allowlist") && e.includes("REQUEST_INSTALL_PACKAGES")));
    assert.ok(bad.errors.some((e) => e.includes('android.hardware.camera" android:required="false"')));
    assert.ok(bad.errors.some((e) => e.includes('QrScannerActivity MUST set android:exported="false"')));
    assert.ok(bad.errors.some((e) => e.includes("androidx.camera:camera-core:1.4.2")));
    assert.ok(bad.errors.some((e) => e.includes("com.google.zxing:core:3.5.3")));
    assert.ok(bad.errors.some((e) => e.includes("androidx.biometric:biometric:1.1.0")));
    assert.ok(bad.errors.some((e) => e.includes("GMS, Firebase, or MLKit")));
    assert.ok(bad.errors.some((e) => e.includes("@sha256:")));
    assert.ok(bad.errors.some((e) => e.includes("distributionSha256Sum")));
    assert.ok(bad.errors.some((e) => e.includes("protobuf-compiler")));
    assert.ok(bad.errors.some((e) => e.includes("libprotobuf-dev")));
    assert.ok(bad.errors.some((e) => e.includes("CMDLINE_TOOLS_SHA256")));
    assert.ok(bad.errors.some((e) => e.includes("minSdk = maxOf(flutter.minSdkVersion, 24)")));

    assert.equal(ALLOWED_ANDROID_PERMISSIONS.size, 3);
    assert.equal(REQUIRED_FOSS_ANDROID_GRADLE_DEPS.length, 6);
    assert.equal(stripXmlComments("<a><!-- hidden --></a>"), "<a></a>");

    assert.equal(assertKeylessFossEnvironment({}).ok, true);
    assert.equal(assertKeylessFossEnvironment({ PCA_BREEZ_API_KEY: "non-empty" }).ok, false);
  } finally {
    fs.rmSync(fakeRepo, { recursive: true, force: true });
  }
});
