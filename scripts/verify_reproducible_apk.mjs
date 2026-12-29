#!/usr/bin/env node
/**
 * Project_Communty_App — Hermetic `--network=none` Reproducible FOSS Android APK Verifier (GC5-09)
 * Governed by ADR-0002 §4 #2 & §7 #6, ADR-0005 §4 #4, SEC-P3-04, SEC-P5S4D-01..04.
 *
 * Pure zero-dependency Node.js ESM script supporting:
 *   - `--audit-static-only`               (instant offline audit wired into `just check-governance` & CI Job 1)
 *   - `--verify-dirs <dirA> <dirB>`       (bit-for-bit SHA-256 + DEX bytecode + embedded ELF FFI export audit)
 *   - default (Stage 6 Docker verification: sequential `--network=none --cap-drop=ALL` build_A + build_B with
 *     distinct hostnames, distinct mount paths, and 2s wall-clock offset, asserting SHA-256(A) == SHA-256(B))
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { verifyExportBuffer } from "./check_prod_ffi_exports.mjs";

export const MAX_APK_BYTES = 35 * 1024 * 1024; // 35 MiB offline per-ABI budget (ADR-0002 §7 #6)
export const MAX_SPARK_APK_BYTES = 50 * 1024 * 1024; // 50 MiB Spark regtest/mainnet per-ABI budget (Option B, uncompressed 16 KiB .so)
export const REQUIRED_ABIS = Object.freeze(["arm64-v8a", "armeabi-v7a"]);

const EOCD_SIG = 0x06054b50;
const CD_HEADER_SIG = 0x02014b50;
const LOCAL_HEADER_SIG = 0x04034b50;
const APK_SIG_BLOCK_MAGIC = Buffer.from("APK Sig Block 42", "ascii");
const MAX_ZIP_ENTRIES = 100_000;

const EXPECTED_ELF_FORMAT_BY_ABI = Object.freeze({
  "arm64-v8a": "ELF64",
  "armeabi-v7a": "ELF32",
});

const FORBIDDEN_APK_ENTRY_PATTERNS = [
  { label: "GMS classes/assets", re: /com\/google\/android\/gms/i },
  { label: "Firebase classes/assets", re: /com\/google\/firebase/i },
  { label: "Firebase Messaging", re: /firebase-messaging/i },
  { label: "Google Play Services", re: /play-services/i },
  { label: "Google MLKit", re: /(?:^|\/|-)mlkit(?:\/|\.|-|$)/i },
  { label: "Firebase Crashlytics", re: /crashlytics/i },
  { label: "APK v1 signature block/SF", re: /^META-INF\/[^/]+\.(?:RSA|DSA|EC|SF)$/i },
];

const UNCONDITIONALLY_FORBIDDEN_DEX_DESCRIPTORS = Object.freeze([
  "Lcom/google/android/gms/",
  "Lcom/google/firebase/",
  "Lcom/google/mlkit/",
  "Lcom/google/firebase/crashlytics/",
]);

/**
 * Exact set of 11 unbundled `compileOnly` external `type_ids` references emitted by Apache-2.0
 * Flutter 3.50.2 `io.flutter:flutter_embedding_release` (`PlayStoreDeferredComponentManager` /
 * `FlutterPlayStoreSplitApplication`). ZERO of these may ever appear in DEX `class_defs`!
 */
export const ALLOWED_FLUTTER_COMPILE_ONLY_PLAY_STUBS = new Set([
  "Lcom/google/android/play/core/splitcompat/SplitCompatApplication;",
  "Lcom/google/android/play/core/splitinstall/SplitInstallException;",
  "Lcom/google/android/play/core/splitinstall/SplitInstallManager;",
  "Lcom/google/android/play/core/splitinstall/SplitInstallManagerFactory;",
  "Lcom/google/android/play/core/splitinstall/SplitInstallRequest$Builder;",
  "Lcom/google/android/play/core/splitinstall/SplitInstallRequest;",
  "Lcom/google/android/play/core/splitinstall/SplitInstallSessionState;",
  "Lcom/google/android/play/core/splitinstall/SplitInstallStateUpdatedListener;",
  "Lcom/google/android/play/core/tasks/OnFailureListener;",
  "Lcom/google/android/play/core/tasks/OnSuccessListener;",
  "Lcom/google/android/play/core/tasks/Task;",
]);

const DEX_HEADER_MIN_BYTES = 112;
const DEX_ENDIAN_CONSTANT = 0x12345678;
const DEX_MAGIC_RE = /^dex\n0\d\d\0/;
const MAX_DEX_STRING_IDS = 2_000_000;
const MAX_DEX_TYPE_IDS = 1_000_000;
const MAX_DEX_CLASS_DEFS = 500_000;
const MAX_DEX_STRING_BYTES = 1_048_576;

const FORBIDDEN_KEYSTORE_EXT_RE = /\.(?:jks|keystore|p12|pfx|pk8)$/i;
const FORBIDDEN_SECRET_REF_RE = /\bsecrets(?:\.[A-Za-z0-9_]+|\s*\[)/i;
const FORBIDDEN_SIGNING_ASSIGN_RE = /\b(?:storePassword|keyPassword)\b\s*[:=]/i;
const FORBIDDEN_GPS_PERM_RE =
  /android\.permission\.ACCESS_(?:FINE|COARSE|BACKGROUND)_LOCATION/i;
const FORBIDDEN_GRADLE_DEP_RE =
  /\b(?:com\.google\.android\.gms|com\.google\.firebase|com\.google\.mlkit)\b/i;

/**
 * Positive 3-permission AndroidManifest allowlist (`ADR-0002` Sprint J Addendum / `SEC-SJ-09`).
 * Any `<uses-permission>` outside this exact set fails closed.
 */
export const ALLOWED_ANDROID_PERMISSIONS = Object.freeze(
  new Set([
    "android.permission.INTERNET",
    "android.permission.CAMERA",
    "android.permission.USE_BIOMETRIC",
  ]),
);

/**
 * Exact pinned pure-FOSS Apache-2.0 Android native dependencies (`ADR-0002` / `SEC-SJ-09`).
 */
export const REQUIRED_FOSS_ANDROID_GRADLE_DEPS = Object.freeze([
  "androidx.camera:camera-core:1.4.2",
  "androidx.camera:camera-camera2:1.4.2",
  "androidx.camera:camera-lifecycle:1.4.2",
  "androidx.camera:camera-view:1.4.2",
  "com.google.zxing:core:3.5.3",
  "androidx.biometric:biometric:1.1.0",
]);

/** Strips XML `<!-- ... -->` comments so commented attributes/tags cannot spoof static audits. */
export function stripXmlComments(xml) {
  return xml.replace(/<!--[\s\S]*?-->/g, "");
}

function walkFiles(dirPath, out = [], skipDirs = new Set([".gradle", "build", ".cxx", "target"])) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (skipDirs.has(entry.name)) continue;
      walkFiles(path.join(dirPath, entry.name), out, skipDirs);
    } else if (entry.isFile()) {
      out.push(path.join(dirPath, entry.name));
    }
  }
  return out;
}

function toPosixRel(fullPath, repoRoot) {
  return path.relative(repoRoot, fullPath).replace(/\\/g, "/");
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const data = fs.readFileSync(filePath);
  hash.update(data);
  return { sha256: hash.digest("hex"), bytes: data.length };
}

/**
 * Strips `//` line comments and `/* ... *\/` block comments (including Kotlin nested block comments)
 * while preserving string literals (`"..."`, `'...'`, `"""..."""`) and newlines.
 */
export function stripKotlinGradleComments(src) {
  let out = "";
  let i = 0;
  let blockDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTriple = false;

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

    if (inTriple) {
      if (src.slice(i, i + 3) === '"""') {
        out += '"""';
        i += 3;
        inTriple = false;
        continue;
      }
      out += ch;
      i += 1;
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === "\\" && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }

    if (inSingle) {
      out += ch;
      if (ch === "\\" && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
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

    if (src.slice(i, i + 3) === '"""') {
      inTriple = true;
      out += '"""';
      i += 3;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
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
 * Pure Node.js ZIP Central Directory parser (zero external npm dependencies).
 * Also inspects the pre-CD area for v2/v3/v4 `"APK Sig Block 42"` magic.
 */
export function parseZipCentralDirectory(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) {
    throw new Error("APK/ZIP buffer is empty or truncated (< 22 bytes)");
  }

  // Locate End of Central Directory (EOCD) scanning backwards from EOF.
  const minScanPos = Math.max(0, buf.length - 22 - 65535);
  let eocdOff = -1;
  for (let pos = buf.length - 22; pos >= minScanPos; pos--) {
    if (buf.readUInt32LE(pos) === EOCD_SIG) {
      const commentLen = buf.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === buf.length) {
        eocdOff = pos;
        break;
      }
    }
  }
  if (eocdOff === -1) {
    throw new Error("Invalid ZIP/APK: End of Central Directory (EOCD) signature not found");
  }

  const totalEntries = buf.readUInt16LE(eocdOff + 10);
  const cdSize = buf.readUInt32LE(eocdOff + 12);
  const cdOffset = buf.readUInt32LE(eocdOff + 16);

  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP entry count (${totalEntries}) exceeds safety cap (${MAX_ZIP_ENTRIES})`);
  }
  if (cdOffset + cdSize > eocdOff) {
    throw new Error(
      `Invalid ZIP/APK: Central Directory (${cdOffset} + ${cdSize}) extends past EOCD (${eocdOff})`,
    );
  }

  // Check for APK Signing Block v2/v3/v4 magic immediately preceding Central Directory.
  const hasApkSigBlock =
    cdOffset >= 16 &&
    buf.subarray(cdOffset - 16, cdOffset).equals(APK_SIG_BLOCK_MAGIC);

  const entries = [];
  let cursor = cdOffset;
  const cdEnd = cdOffset + cdSize;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > cdEnd) {
      throw new Error(`Truncated ZIP Central Directory entry #${i} at offset ${cursor}`);
    }
    const sig = buf.readUInt32LE(cursor);
    if (sig !== CD_HEADER_SIG) {
      throw new Error(
        `Invalid ZIP Central Directory header signature 0x${sig.toString(16)} at entry #${i}`,
      );
    }

    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const dosTime = buf.readUInt16LE(cursor + 12);
    const dosDate = buf.readUInt16LE(cursor + 14);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);

    const nameStart = cursor + 46;
    const nextCursor = nameStart + nameLen + extraLen + commentLen;
    if (nextCursor > cdEnd) {
      throw new Error(`ZIP Central Directory entry #${i} overflows Central Directory bounds`);
    }

    const name = buf.subarray(nameStart, nameStart + nameLen).toString("utf8");
    entries.push({
      name,
      compressionMethod,
      dosTime,
      dosDate,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });
    cursor = nextCursor;
  }

  return { entries, hasApkSigBlock, totalApkBytes: buf.length };
}

/**
 * Extracts and bounds-checks a single ZIP entry (`ZIP_STORED` method 0 or `ZIP_DEFLATED` method 8)
 * using built-in `node:zlib` (`inflateRawSync` with strict `maxOutputLength`).
 */
export function extractZipEntryBuffer(buf, entry, maxOutputBytes = MAX_APK_BYTES) {
  const lhOff = entry.localHeaderOffset;
  if (!Number.isInteger(lhOff) || lhOff < 0 || lhOff + 30 > buf.length) {
    throw new Error(`Invalid local header offset (${lhOff}) for ZIP entry ${entry.name}`);
  }
  const localSig = buf.readUInt32LE(lhOff);
  if (localSig !== LOCAL_HEADER_SIG) {
    throw new Error(
      `Invalid ZIP local file header signature 0x${localSig.toString(16)} for ${entry.name}`,
    );
  }

  const localNameLen = buf.readUInt16LE(lhOff + 26);
  const localExtraLen = buf.readUInt16LE(lhOff + 28);
  const dataStart = lhOff + 30 + localNameLen + localExtraLen;
  const dataEnd = dataStart + entry.compressedSize;

  if (dataStart > buf.length || dataEnd > buf.length) {
    throw new Error(`ZIP entry ${entry.name} payload (${dataStart}..${dataEnd}) overflows buffer`);
  }
  if (entry.uncompressedSize > maxOutputBytes) {
    throw new Error(
      `ZIP entry ${entry.name} uncompressed size (${entry.uncompressedSize} B) exceeds limit (${maxOutputBytes} B)`,
    );
  }

  const rawSlice = buf.subarray(dataStart, dataEnd);
  if (entry.compressionMethod === 0) {
    if (entry.compressedSize !== entry.uncompressedSize) {
      throw new Error(
        `Malformed ZIP_STORED entry ${entry.name}: compressedSize (${entry.compressedSize}) != uncompressedSize (${entry.uncompressedSize})`,
      );
    }
    return Buffer.from(rawSlice);
  }

  if (entry.compressionMethod === 8) {
    const inflated = zlib.inflateRawSync(rawSlice, { maxOutputLength: maxOutputBytes });
    if (inflated.length !== entry.uncompressedSize) {
      throw new Error(
        `ZIP_DEFLATED size mismatch for ${entry.name}: inflated ${inflated.length} B != declared ${entry.uncompressedSize} B`,
      );
    }
    return inflated;
  }

  throw new Error(
    `Unsupported ZIP compression method ${entry.compressionMethod} for entry ${entry.name}`,
  );
}

/** Decodes a bounded 32-bit DEX ULEB128 value (fail-closed on truncation or >5-byte overflow). */
function readDexUleb128(buf, startOff, limitOff, label) {
  let result = 0;
  let shift = 0;
  let pos = startOff;
  for (let i = 0; i < 5; i++) {
    if (pos >= limitOff) {
      throw new Error(`Truncated DEX ULEB128 in ${label} at offset ${startOff}`);
    }
    const byte = buf[pos++];
    if (i === 4 && (byte & 0xf0) !== 0) {
      throw new Error(`DEX ULEB128 overflow (> 32 bits) in ${label} at offset ${startOff}`);
    }
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOff: pos };
    }
    shift += 7;
  }
  throw new Error(`DEX ULEB128 exceeded 5-byte limit in ${label} at offset ${startOff}`);
}

/**
 * Fail-closed Android DEX binary parser validating header magic, endian tag, file size, and
 * `string_ids`, `type_ids`, and `class_defs` tables (zero silent fallbacks on corruption).
 */
export function parseDexMetadata(dexBuf, entryName = "classes.dex") {
  if (!Buffer.isBuffer(dexBuf) || dexBuf.length < DEX_HEADER_MIN_BYTES) {
    throw new Error(
      `Truncated Android DEX buffer in ${entryName} (${dexBuf?.length ?? 0} < ${DEX_HEADER_MIN_BYTES} B)`,
    );
  }

  const magicStr = dexBuf.subarray(0, 8).toString("latin1");
  if (!DEX_MAGIC_RE.test(magicStr)) {
    throw new Error(`Invalid Android DEX magic header in ${entryName} (expected /^dex\\n0\\d\\d\\0/)`);
  }

  const fileSize = dexBuf.readUInt32LE(32);
  const headerSize = dexBuf.readUInt32LE(36);
  const endianTag = dexBuf.readUInt32LE(40);

  if (endianTag !== DEX_ENDIAN_CONSTANT) {
    throw new Error(
      `Invalid Android DEX endian_tag 0x${endianTag.toString(16)} in ${entryName} (expected 0x12345678)`,
    );
  }
  if (fileSize < DEX_HEADER_MIN_BYTES || fileSize > dexBuf.length) {
    throw new Error(
      `Invalid Android DEX file_size (${fileSize} B) in ${entryName} (buffer=${dexBuf.length} B)`,
    );
  }
  if (headerSize < DEX_HEADER_MIN_BYTES || headerSize > fileSize) {
    throw new Error(`Invalid Android DEX header_size (${headerSize} B) in ${entryName}`);
  }

  const stringIdsSize = dexBuf.readUInt32LE(56);
  const stringIdsOff = dexBuf.readUInt32LE(60);
  const typeIdsSize = dexBuf.readUInt32LE(64);
  const typeIdsOff = dexBuf.readUInt32LE(68);
  const classDefsSize = dexBuf.readUInt32LE(96);
  const classDefsOff = dexBuf.readUInt32LE(100);

  if (stringIdsSize > MAX_DEX_STRING_IDS) {
    throw new Error(`DEX string_ids_size (${stringIdsSize}) exceeds cap in ${entryName}`);
  }
  if (typeIdsSize > MAX_DEX_TYPE_IDS) {
    throw new Error(`DEX type_ids_size (${typeIdsSize}) exceeds cap in ${entryName}`);
  }
  if (classDefsSize > MAX_DEX_CLASS_DEFS) {
    throw new Error(`DEX class_defs_size (${classDefsSize}) exceeds cap in ${entryName}`);
  }

  if (stringIdsSize > 0 && (stringIdsOff < headerSize || stringIdsOff + stringIdsSize * 4 > fileSize)) {
    throw new Error(`DEX string_ids table out of bounds in ${entryName}`);
  }
  if (typeIdsSize > 0 && (typeIdsOff < headerSize || typeIdsOff + typeIdsSize * 4 > fileSize)) {
    throw new Error(`DEX type_ids table out of bounds in ${entryName}`);
  }
  if (classDefsSize > 0 && (classDefsOff < headerSize || classDefsOff + classDefsSize * 32 > fileSize)) {
    throw new Error(`DEX class_defs table out of bounds in ${entryName}`);
  }

  const strings = new Array(stringIdsSize);
  for (let i = 0; i < stringIdsSize; i++) {
    const dataOff = dexBuf.readUInt32LE(stringIdsOff + i * 4);
    if (dataOff < headerSize || dataOff >= fileSize) {
      throw new Error(`DEX string_ids[${i}] data_off (${dataOff}) out of bounds in ${entryName}`);
    }
    const { nextOff } = readDexUleb128(dexBuf, dataOff, fileSize, `${entryName}:string_ids[${i}]`);
    const scanEnd = Math.min(fileSize, nextOff + MAX_DEX_STRING_BYTES + 1);
    let nulPos = -1;
    for (let p = nextOff; p < scanEnd; p++) {
      if (dexBuf[p] === 0) {
        nulPos = p;
        break;
      }
    }
    if (nulPos === -1) {
      throw new Error(`Unterminated or oversized DEX MUTF-8 string[${i}] in ${entryName}`);
    }
    strings[i] = dexBuf.subarray(nextOff, nulPos).toString("utf8");
  }

  const typeDescriptors = new Array(typeIdsSize);
  for (let i = 0; i < typeIdsSize; i++) {
    const strIdx = dexBuf.readUInt32LE(typeIdsOff + i * 4);
    if (strIdx >= stringIdsSize) {
      throw new Error(`DEX type_ids[${i}] descriptor_idx (${strIdx}) >= string_ids_size (${stringIdsSize}) in ${entryName}`);
    }
    typeDescriptors[i] = strings[strIdx];
  }

  const definedClasses = new Array(classDefsSize);
  for (let i = 0; i < classDefsSize; i++) {
    const typeIdx = dexBuf.readUInt32LE(classDefsOff + i * 32);
    if (typeIdx >= typeIdsSize) {
      throw new Error(`DEX class_defs[${i}] class_idx (${typeIdx}) >= type_ids_size (${typeIdsSize}) in ${entryName}`);
    }
    definedClasses[i] = typeDescriptors[typeIdx];
  }

  return { fileSize, strings, typeDescriptors, definedClasses };
}

function scanStringForPlayDescriptors(text, sourceLabel, errors) {
  const needle = "Lcom/google/android/play/";
  let pos = 0;
  while (true) {
    const idx = text.indexOf(needle, pos);
    if (idx === -1) break;
    let end = idx + needle.length;
    let terminated = false;
    while (end < text.length && end - idx <= 256) {
      const ch = text[end];
      if (ch === ";") {
        end += 1;
        terminated = true;
        break;
      }
      if (!/[A-Za-z0-9_$/]/.test(ch)) {
        break;
      }
      end += 1;
    }
    const found = text.slice(idx, end);
    if (!terminated) {
      errors.push(
        `Malformed or unterminated Play descriptor '${found}' detected in ${sourceLabel}`,
      );
    } else if (!ALLOWED_FLUTTER_COMPILE_ONLY_PLAY_STUBS.has(found)) {
      errors.push(
        `Un-allowlisted Play bytecode descriptor '${found}' detected in ${sourceLabel}`,
      );
    }
    pos = Math.max(end, idx + needle.length);
  }
}

/**
 * Fail-closed Android DEX bytecode auditor (`SEC-P5S4D-01` Option A):
 *   1. Strictly parses DEX header + `string_ids` + `type_ids` + `class_defs` (fails closed on corruption).
 *   2. Unconditionally bans GMS, Firebase, MLKit, and Crashlytics across raw bytes, `string_ids`, and `class_defs`.
 *   3. Hard-fails if ANY `Lcom/google/android/play/` class is DEFINED in `class_defs` (even if in the 11-stub set!).
 *   4. Hard-fails if ANY `Lcom/google/android/play/` reference in `string_ids`, `type_ids`, or raw bytes is
 *      malformed/unterminated or outside the exact 11-descriptor Flutter 3.50.2 `compileOnly` allowlist Set.
 */
export function scanDexBufferForForbiddenClasses(dexBuf, entryName = "classes.dex") {
  const errors = [];
  let meta;
  try {
    meta = parseDexMetadata(dexBuf, entryName);
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
    return { ok: false, definedClassCount: 0, errors };
  }

  const rawLatin1 = dexBuf.subarray(0, meta.fileSize).toString("latin1");

  // 1. Unconditional ban across raw bytes, string_ids, and class_defs for GMS/Firebase/MLKit/Crashlytics.
  for (const descriptor of UNCONDITIONALLY_FORBIDDEN_DEX_DESCRIPTORS) {
    if (rawLatin1.includes(descriptor)) {
      errors.push(
        `Forbidden proprietary Android bytecode descriptor '${descriptor}' detected in ${entryName}`,
      );
    }
  }
  for (const s of meta.strings) {
    for (const descriptor of UNCONDITIONALLY_FORBIDDEN_DEX_DESCRIPTORS) {
      if (s.includes(descriptor)) {
        errors.push(
          `Forbidden proprietary DEX string_id '${s}' detected in ${entryName}`,
        );
      }
    }
    if (s.includes("Lcom/google/android/play/")) {
      scanStringForPlayDescriptors(s, `${entryName}:string_ids`, errors);
    }
  }

  // 2. Hard-fail if ANY com.google.android.play.* class is DEFINED in class_defs (0 bundled Play classes allowed!).
  for (const cls of meta.definedClasses) {
    for (const descriptor of UNCONDITIONALLY_FORBIDDEN_DEX_DESCRIPTORS) {
      if (cls.startsWith(descriptor)) {
        errors.push(`Forbidden proprietary class '${cls}' defined in ${entryName}:class_defs`);
      }
    }
    if (cls.startsWith("Lcom/google/android/play/")) {
      errors.push(
        `Forbidden Play Core class '${cls}' is DEFINED (bundled) in ${entryName}:class_defs`,
      );
    }
  }

  // 3. Scan raw DEX bytes for any Play descriptor outside the exact 11-stub compileOnly Set or unterminated.
  scanStringForPlayDescriptors(rawLatin1, `${entryName}:raw`, errors);

  // Deduplicate identical errors while preserving order.
  const uniqueErrors = [...new Set(errors)];
  return { ok: uniqueErrors.length === 0, definedClassCount: meta.definedClasses.length, errors: uniqueErrors };
}

/**
 * Audits parsed APK entries for zero GMS/Firebase/Play blobs, strictly unsigned status,
 * required Flutter + Rust FFI binaries for `expectedAbi`, and tiered size cap
 * (`<= 35 MiB` offline baseline; `<= 50 MiB` Spark `regtest`/`mainnet`).
 */
export function auditApkEntries(entries, expectedAbi, sizeOrOptions = 0, maybeOptions = {}) {
  const isObj = typeof sizeOrOptions === "object" && sizeOrOptions !== null;
  const totalApkBytes = isObj ? (sizeOrOptions.sizeBytes ?? 0) : sizeOrOptions;
  const options = isObj ? sizeOrOptions : maybeOptions;
  const hasApkSigBlock = Boolean(options.hasApkSigBlock || options.hasApkSigBlockV2Plus);
  const maxApkBytes =
    typeof options.maxApkBytes === "number" && options.maxApkBytes > 0
      ? options.maxApkBytes
      : MAX_APK_BYTES;
  const budgetMiB = Math.round(maxApkBytes / (1024 * 1024));

  const errors = [];
  const names = new Set();

  if (hasApkSigBlock) {
    errors.push(
      `APK for ${expectedAbi} contains an APK Signing Block (v2/v3/v4); release build must be strictly unsigned`,
    );
  }

  if (totalApkBytes > maxApkBytes) {
    errors.push(
      `APK for ${expectedAbi} size (${totalApkBytes} B) exceeds ${budgetMiB} MiB (${budgetMiB} MB) budget (${maxApkBytes} B)`,
    );
  }

  for (const entry of entries) {
    const entryName = typeof entry === "string" ? entry : entry.name;
    names.add(entryName);
    for (const forbidden of FORBIDDEN_APK_ENTRY_PATTERNS) {
      if (forbidden.re.test(entryName)) {
        errors.push(
          `Forbidden ${forbidden.label} entry detected in ${expectedAbi} APK: ${entryName}`,
        );
      }
    }
  }

  const requiredEntries = [
    "AndroidManifest.xml",
    "classes.dex",
    `lib/${expectedAbi}/libapp_runtime.so`,
    `lib/${expectedAbi}/libapp.so`,
  ];
  for (const req of requiredEntries) {
    if (!names.has(req)) {
      errors.push(`Missing required entry in ${expectedAbi} APK: ${req}`);
    }
  }

  return { ok: errors.length === 0, entryCount: entries.length, errors };
}

/**
 * Full binary APK audit (`SEC-P5S4D-01`):
 *   1. ZIP Central Directory + unsigned v1/v2/v3/v4 + tiered size cap (`<= 35 MiB` offline / `<= 50 MiB` Spark) + required entries
 *   2. Extracts EVERY `classes*.dex` (stored or deflated) and scans bytecode descriptors
 *   3. Extracts `lib/<expectedAbi>/libapp_runtime.so` and verifies genuine ELF64/ELF32
 *      dynamic export table (`17` prod / `0` test / `0` undeclared `pca_runtime_*` symbols)
 */
export function auditApkBuffer(buf, expectedAbi, label = expectedAbi, maxApkBytes = MAX_APK_BYTES) {
  const { entries, hasApkSigBlock, totalApkBytes } = parseZipCentralDirectory(buf);
  const entryAudit = auditApkEntries(entries, expectedAbi, {
    sizeBytes: totalApkBytes,
    hasApkSigBlockV2Plus: hasApkSigBlock,
    maxApkBytes,
  });
  const errors = [...entryAudit.errors];

  // 1. Extract and scan every classes*.dex bytecode archive entry (fail closed if 0 DEX files).
  const dexEntries = entries.filter((e) => /^classes\d*\.dex$/.test(e.name));
  if (dexEntries.length === 0) {
    errors.push(`No classes*.dex entries found in ${label}`);
  } else {
    for (const dexEntry of dexEntries) {
      try {
        const dexBuf = extractZipEntryBuffer(buf, dexEntry, maxApkBytes);
        const dexScan = scanDexBufferForForbiddenClasses(dexBuf, `${label}:${dexEntry.name}`);
        if (!dexScan.ok) {
          errors.push(...dexScan.errors);
        }
      } catch (err) {
        errors.push(
          `Failed extracting ${label}:${dexEntry.name}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  }

  // 2. Extract embedded Rust FFI cdylib and verify genuine ELF64/ELF32 17-prod/0-test export table.
  let elfFormat = null;
  const expectedSoName = `lib/${expectedAbi}/libapp_runtime.so`;
  const soEntry = entries.find((e) => e.name === expectedSoName);
  if (soEntry) {
    try {
      const soBuf = extractZipEntryBuffer(buf, soEntry, maxApkBytes);
      const elfRes = verifyExportBuffer(soBuf);
      elfFormat = elfRes.format;
      if (!elfRes.ok) {
        for (const err of elfRes.errors) {
          errors.push(`${label}:${expectedSoName} ELF export audit failed: ${err}`);
        }
      }
      const expectedElfFormat = EXPECTED_ELF_FORMAT_BY_ABI[expectedAbi];
      if (expectedElfFormat && elfRes.format !== expectedElfFormat) {
        errors.push(
          `${label}:${expectedSoName} ELF architecture mismatch: got ${elfRes.format}, expected ${expectedElfFormat} for ${expectedAbi}`,
        );
      }
    } catch (err) {
      errors.push(
        `Failed extracting/auditing ${label}:${expectedSoName}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return {
    ok: errors.length === 0,
    entryCount: entries.length,
    dexCount: dexEntries.length,
    elfFormat,
    errors,
  };
}

/** Parses and fully audits an APK file on disk (ZIP + DEX bytecode + embedded ELF export table). */
export function auditApkFile(apkPath, expectedAbi, maxApkBytes = MAX_APK_BYTES) {
  if (!fs.existsSync(apkPath)) {
    return { ok: false, entryCount: 0, dexCount: 0, elfFormat: null, errors: [`APK file not found: ${apkPath}`] };
  }
  const buf = fs.readFileSync(apkPath);
  return auditApkBuffer(buf, expectedAbi, path.basename(apkPath), maxApkBytes);
}

/**
 * Static audit enforcing SEC-P3-04 / GC5-09 / SEC-P5S4D-04:
 *   - Zero signing keystores (*.jks, *.keystore, *.p12, *.pfx, *.pk8, key.properties)
 *   - Zero storePassword / keyPassword secrets, debug keystore fallback, or signingConfigs.create
 *   - Zero secrets.* references in .ci/reproducible-apk/** and .github/workflows/**
 *   - Digest-pinned builder Dockerfile + SHA-verified Flutter & Android cmdline-tools
 *   - Gradle wrapper SHA-256 pin, uncommented dependenciesInfo=false & signingConfig=null, Zero-GPS Manifest
 */
export function auditNoCiSigningKeys(repoRoot) {
  const errors = [];
  const scanRoots = [
    path.join(repoRoot, ".ci", "reproducible-apk"),
    path.join(repoRoot, ".github", "workflows"),
    path.join(repoRoot, "apps", "client_flutter", "android"),
  ];

  let scannedCount = 0;
  for (const rootDir of scanRoots) {
    if (!fs.existsSync(rootDir)) continue;
    for (const full of walkFiles(rootDir)) {
      const rel = toPosixRel(full, repoRoot);
      const base = path.basename(full).toLowerCase();
      scannedCount += 1;

      if (FORBIDDEN_KEYSTORE_EXT_RE.test(base) || base === "key.properties") {
        errors.push(`Forbidden signing keystore/properties file committed in repo: ${rel}`);
        continue;
      }

      const buf = fs.readFileSync(full);
      if (buf.subarray(0, 8192).includes(0)) continue; // skip binary assets (e.g., ic_launcher.png)

      const text = buf.toString("utf8");
      const lines = text.split(/\r?\n/);

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (FORBIDDEN_SIGNING_ASSIGN_RE.test(line)) {
          errors.push(`Forbidden signing password assignment at ${rel}:${i + 1}`);
        }
        if (
          (rel.startsWith(".ci/reproducible-apk/") || rel.startsWith(".github/workflows/")) &&
          !trimmed.startsWith("#") &&
          FORBIDDEN_SECRET_REF_RE.test(line)
        ) {
          errors.push(`Forbidden CI secrets.* reference at ${rel}:${i + 1}`);
        }
      }
    }
  }

  // Verify app/build.gradle.kts (comment-stripped!) enforces unsigned release + F-Droid dependenciesInfo strip.
  const appGradlePath = path.join(repoRoot, "apps", "client_flutter", "android", "app", "build.gradle.kts");
  if (!fs.existsSync(appGradlePath)) {
    errors.push("Missing required Android Gradle config: apps/client_flutter/android/app/build.gradle.kts");
  } else {
    const rawGradle = fs.readFileSync(appGradlePath, "utf8");
    const gradleCode = stripKotlinGradleComments(rawGradle);
    if (
      /signingConfigs\.getByName\s*\(\s*["']debug["']\s*\)/.test(gradleCode) ||
      /signingConfigs\s*\[\s*["']debug["']\s*\]/.test(gradleCode)
    ) {
      errors.push(
        'apps/client_flutter/android/app/build.gradle.kts must NOT fall back to debug signingConfig in release builds',
      );
    }
    if (/signingConfigs\.create\s*\(/.test(gradleCode)) {
      errors.push(
        "apps/client_flutter/android/app/build.gradle.kts must NOT define release signingConfigs.create(...); signing is offline-only (SEC-P3-04)",
      );
    }
    if (!/\bsigningConfig\s*=\s*null\b/.test(gradleCode)) {
      errors.push("apps/client_flutter/android/app/build.gradle.kts release buildType must explicitly set uncommented signingConfig = null");
    }
    if (!/\bincludeInApk\s*=\s*false\b/.test(gradleCode) || !/\bincludeInBundle\s*=\s*false\b/.test(gradleCode)) {
      errors.push(
        "apps/client_flutter/android/app/build.gradle.kts must disable dependenciesInfo (includeInApk = false, includeInBundle = false)",
      );
    }
    if (!/\bminSdk\s*=\s*maxOf\s*\(\s*flutter\.minSdkVersion\s*,\s*24\s*\)/.test(gradleCode)) {
      errors.push(
        "apps/client_flutter/android/app/build.gradle.kts must explicitly enforce minSdk = maxOf(flutter.minSdkVersion, 24) (SEC-P5S4D-05)",
      );
    }
    for (const dep of REQUIRED_FOSS_ANDROID_GRADLE_DEPS) {
      const escapedDep = dep.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const depRe = new RegExp(`["']${escapedDep}["']`);
      if (!depRe.test(gradleCode)) {
        errors.push(
          `apps/client_flutter/android/app/build.gradle.kts must pin pure-FOSS dependency "${dep}" (ADR-0002 / SEC-SJ-09)`,
        );
      }
    }
    if (FORBIDDEN_GRADLE_DEP_RE.test(gradleCode)) {
      errors.push(
        "apps/client_flutter/android/app/build.gradle.kts must NEVER depend on GMS, Firebase, or MLKit (ADR-0002 / SEC-SJ-09)",
      );
    }
  }

  // Verify Gradle wrapper distributionSha256Sum pin.
  const wrapperPropsPath = path.join(
    repoRoot,
    "apps",
    "client_flutter",
    "android",
    "gradle",
    "wrapper",
    "gradle-wrapper.properties",
  );
  if (!fs.existsSync(wrapperPropsPath)) {
    errors.push("Missing gradle-wrapper.properties under apps/client_flutter/android/gradle/wrapper/");
  } else {
    const wrapperProps = fs.readFileSync(wrapperPropsPath, "utf8");
    if (!/^distributionSha256Sum=[0-9a-f]{64}\s*$/m.test(wrapperProps)) {
      errors.push("gradle-wrapper.properties must pin exact 64-hex distributionSha256Sum");
    }
  }

  // Verify hardened AndroidManifest.xml (positive 3-permission allowlist, Zero-GPS,
  // optional camera uses-feature, non-exported QrScannerActivity, allowBackup=false, usesCleartextTraffic=false).
  const manifestPath = path.join(
    repoRoot,
    "apps",
    "client_flutter",
    "android",
    "app",
    "src",
    "main",
    "AndroidManifest.xml",
  );
  if (!fs.existsSync(manifestPath)) {
    errors.push("Missing AndroidManifest.xml under apps/client_flutter/android/app/src/main/");
  } else {
    const manifest = fs.readFileSync(manifestPath, "utf8");
    const manifestCode = stripXmlComments(manifest);
    const permTagRe = /<uses-permission(?:-sdk-23)?\b([^>]*)\/?>/gi;
    const declaredPermissions = new Set();
    let permMatch;
    while ((permMatch = permTagRe.exec(manifestCode)) !== null) {
      const attrs = permMatch[1];
      const nameMatch = attrs.match(/\bandroid:name\s*=\s*["']([^"']+)["']/);
      if (!nameMatch) {
        errors.push("AndroidManifest.xml contains <uses-permission> without android:name");
        continue;
      }
      const permName = nameMatch[1].trim();
      declaredPermissions.add(permName);
      if (FORBIDDEN_GPS_PERM_RE.test(permName)) {
        errors.push(`AndroidManifest.xml violates Zero-GPS invariant (location permission found: ${permName})`);
      } else if (!ALLOWED_ANDROID_PERMISSIONS.has(permName)) {
        errors.push(
          `AndroidManifest.xml violates positive 3-permission allowlist (unauthorized permission: ${permName}; allowed: ${[...ALLOWED_ANDROID_PERMISSIONS].join(", ")})`,
        );
      }
    }
    for (const requiredPerm of ALLOWED_ANDROID_PERMISSIONS) {
      if (!declaredPermissions.has(requiredPerm)) {
        errors.push(`AndroidManifest.xml must declare ${requiredPerm} (positive 3-permission allowlist)`);
      }
    }
    if (FORBIDDEN_GPS_PERM_RE.test(manifestCode) && !errors.some((e) => e.includes("Zero-GPS"))) {
      errors.push("AndroidManifest.xml violates Zero-GPS invariant (location permission found)");
    }

    const featureTags = [...manifestCode.matchAll(/<uses-feature\b([^>]*)\/?>/gi)].map((m) => m[1]);
    const hasOptionalCameraFeature = featureTags.some(
      (attrs) =>
        /\bandroid:name\s*=\s*["']android\.hardware\.camera["']/.test(attrs) &&
        /\bandroid:required\s*=\s*["']false["']/.test(attrs),
    );
    if (!hasOptionalCameraFeature) {
      errors.push(
        'AndroidManifest.xml must declare <uses-feature android:name="android.hardware.camera" android:required="false" /> (SEC-SJ-09)',
      );
    }

    const activityTags = [...manifestCode.matchAll(/<activity\b([^>]*)>/gi)].map((m) => m[1]);
    const qrActivityTags = activityTags.filter((attrs) =>
      /\bandroid:name\s*=\s*["'](?:org\.kijiji\.community)?\.security\.QrScannerActivity["']/.test(attrs),
    );
    if (qrActivityTags.length === 0) {
      errors.push(
        'AndroidManifest.xml must register .security.QrScannerActivity with android:exported="false" (SEC-SJ-02 / SEC-SJ-09)',
      );
    } else if (qrActivityTags.some((attrs) => !/\bandroid:exported\s*=\s*["']false["']/.test(attrs))) {
      errors.push(
        'AndroidManifest.xml .security.QrScannerActivity MUST set android:exported="false" (SEC-SJ-02 / SEC-SJ-09)',
      );
    }

    if (!/\bandroid:allowBackup\s*=\s*["']false["']/.test(manifestCode)) {
      errors.push('AndroidManifest.xml must set android:allowBackup="false"');
    }
    if (!/\bandroid:usesCleartextTraffic\s*=\s*["']false["']/.test(manifestCode)) {
      errors.push('AndroidManifest.xml must set android:usesCleartextTraffic="false"');
    }
  }

  // Verify digest-pinned .ci/reproducible-apk/Dockerfile.
  const dockerfilePath = path.join(repoRoot, ".ci", "reproducible-apk", "Dockerfile");
  if (!fs.existsSync(dockerfilePath)) {
    errors.push("Missing required builder Dockerfile: .ci/reproducible-apk/Dockerfile");
  } else {
    const df = fs.readFileSync(dockerfilePath, "utf8");
    const fromLines = df
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => /^FROM\s+/i.test(l));
    if (fromLines.length === 0) {
      errors.push(".ci/reproducible-apk/Dockerfile missing FROM instruction");
    }
    for (const fl of fromLines) {
      if (!/@sha256:[0-9a-f]{64}\b/.test(fl)) {
        errors.push(`.ci/reproducible-apk/Dockerfile FROM line must be pinned by @sha256:<64-hex>: ${fl}`);
      }
    }
    if (!/FLUTTER_SHA256="?[0-9a-f]{64}"?/.test(df) || !/sha256sum\s+-c/.test(df)) {
      errors.push(".ci/reproducible-apk/Dockerfile must verify Flutter SDK tarball with FLUTTER_SHA256 + sha256sum -c");
    }
    if (!/CMDLINE_TOOLS_SHA256="?[0-9a-f]{64}"?/.test(df)) {
      errors.push(".ci/reproducible-apk/Dockerfile must pin 64-hex CMDLINE_TOOLS_SHA256 (SEC-P5S4D-05)");
    }
    const sha256CheckMatches = df.match(/sha256sum\s+-c/g) ?? [];
    if (sha256CheckMatches.length < 2) {
      errors.push(".ci/reproducible-apk/Dockerfile must run sha256sum -c for BOTH Flutter SDK and Android cmdline-tools");
    }
    if (/\bsha1sum\b/i.test(df)) {
      errors.push(".ci/reproducible-apk/Dockerfile must NOT use sha1sum (use sha256sum -c strictly per SEC-P5S4D-05)");
    }
    if (!/\bprotobuf-compiler\b/.test(df)) {
      errors.push(".ci/reproducible-apk/Dockerfile must install protobuf-compiler (protoc) for hermetic offline Spark builds (SEC-FC-07)");
    }
    if (!/\blibprotobuf-dev\b/.test(df)) {
      errors.push(".ci/reproducible-apk/Dockerfile must install libprotobuf-dev (well-known google/protobuf/*.proto headers) alongside protobuf-compiler (OPS-FC-03)");
    }
    if (/\bPCA_BREEZ_API_KEY\b/i.test(df)) {
      errors.push(".ci/reproducible-apk/Dockerfile must NEVER declare or bake PCA_BREEZ_API_KEY into Docker layers (CR-P3-07 / SEC-FC-07)");
    }
  }

  // Verify keyless GC5-09 guard & fail-closed PCA_SPARK_BUILD_MODE in build_reproducible_apk.sh.
  const buildScriptPath = path.join(repoRoot, ".ci", "reproducible-apk", "build_reproducible_apk.sh");
  if (!fs.existsSync(buildScriptPath)) {
    errors.push("Missing required build entrypoint: .ci/reproducible-apk/build_reproducible_apk.sh");
  } else {
    const buildSh = fs.readFileSync(buildScriptPath, "utf8");
    if (!/\bPCA_SPARK_BUILD_MODE\b/.test(buildSh)) {
      errors.push(".ci/reproducible-apk/build_reproducible_apk.sh must enforce PCA_SPARK_BUILD_MODE (offline|regtest|mainnet)");
    }
    if (!/\bPCA_CONFIRM_GC5_10_MAINNET_BUILD\b/.test(buildSh)) {
      errors.push(".ci/reproducible-apk/build_reproducible_apk.sh must fail closed on mainnet without PCA_CONFIRM_GC5_10_MAINNET_BUILD=YES");
    }
    if (!/\bPCA_REPRODUCIBLE_FOSS_MODE\b/.test(buildSh) || !/\bPCA_BREEZ_API_KEY\b/.test(buildSh)) {
      errors.push(".ci/reproducible-apk/build_reproducible_apk.sh must enforce the keyless GC5-09 PCA_BREEZ_API_KEY guard");
    }
    if (!/\bMAX_APK_BYTES=36700160\b/.test(buildSh) || !/\bMAX_APK_BYTES=52428800\b/.test(buildSh)) {
      errors.push(".ci/reproducible-apk/build_reproducible_apk.sh must enforce tiered Option B APK size ceilings (36700160 offline / 52428800 Spark)");
    }
  }

  return { ok: errors.length === 0, scannedCount, errors };
}

/**
 * Keyless GC5-09 reproducible FOSS guard (`ADR-0003` §4.1 #2 (j), `SEC-FC-07`):
 * fails closed if `PCA_BREEZ_API_KEY` is non-empty in the environment so clean-room FOSS
 * verification never accidentally depends on a secret/rate-limit token.
 */
export function assertKeylessFossEnvironment(env = process.env) {
  const raw = env?.PCA_BREEZ_API_KEY;
  if (typeof raw === "string" && raw.trim().length > 0) {
    return {
      ok: false,
      errors: [
        "GC5-09 keyless reproducible FOSS build violated: PCA_BREEZ_API_KEY must be unset/empty during reproducible verification (CR-P3-07 / SEC-FC-07)",
      ],
    };
  }
  return { ok: true, errors: [] };
}

/** Compares SHA-256 digests of both split-ABI unsigned APKs across two build output dirs. */
export function compareBuildDigests(dirA, dirB) {
  const errors = [];
  const digests = {};

  for (const abi of REQUIRED_ABIS) {
    const fileName = `foss-${abi}-unsigned.apk`;
    const pathA = path.join(dirA, fileName);
    const pathB = path.join(dirB, fileName);

    if (!fs.existsSync(pathA)) {
      errors.push(`Build A missing expected output: ${pathA}`);
      continue;
    }
    if (!fs.existsSync(pathB)) {
      errors.push(`Build B missing expected output: ${pathB}`);
      continue;
    }

    const resA = sha256File(pathA);
    const resB = sha256File(pathB);
    digests[abi] = {
      fileName,
      shaA: resA.sha256,
      shaB: resB.sha256,
      bytesA: resA.bytes,
      bytesB: resB.bytes,
    };

    if (resA.bytes === 0 || resB.bytes === 0) {
      errors.push(`Empty APK produced for ${abi} (bytesA=${resA.bytes}, bytesB=${resB.bytes})`);
    }
    if (resA.sha256 !== resB.sha256) {
      errors.push(
        `REPRODUCIBILITY FAILURE for ${fileName}: Build A (${resA.sha256}) != Build B (${resB.sha256})`,
      );
    }
  }

  return { ok: errors.length === 0, digests, errors };
}

function sleepSyncMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Verifies two build output directories end-to-end:
 *   - Static signing-key/pin audit
 *   - Bit-for-bit SHA-256 parity across both split-ABI unsigned APKs
 *   - Byte-for-byte `SHA256SUMS.unsigned.txt` parity whenever present (or required)
 *   - Full binary audit (ZIP + every `classes*.dex` bytecode scan + embedded ELF64/ELF32 17-export check)
 */
export function verifyTwoDirs(
  repoRoot,
  dirA,
  dirB,
  { requireManifest = false, maxApkBytes = MAX_APK_BYTES } = {},
) {
  const staticAudit = auditNoCiSigningKeys(repoRoot);
  const digestCheck = compareBuildDigests(dirA, dirB);
  const apkErrors = [];
  const manifestErrors = [];
  const apkAudits = {};

  const manifestA = path.join(dirA, "SHA256SUMS.unsigned.txt");
  const manifestB = path.join(dirB, "SHA256SUMS.unsigned.txt");
  const hasManifestA = fs.existsSync(manifestA);
  const hasManifestB = fs.existsSync(manifestB);
  let manifestVerified = false;

  if (requireManifest || hasManifestA || hasManifestB) {
    if (!hasManifestA) {
      manifestErrors.push(`Build A missing SHA256SUMS.unsigned.txt: ${manifestA}`);
    } else if (!hasManifestB) {
      manifestErrors.push(`Build B missing SHA256SUMS.unsigned.txt: ${manifestB}`);
    } else {
      const bufA = fs.readFileSync(manifestA);
      const bufB = fs.readFileSync(manifestB);
      if (bufA.length === 0 || bufB.length === 0) {
        manifestErrors.push("SHA256SUMS.unsigned.txt is empty");
      } else if (!bufA.equals(bufB)) {
        manifestErrors.push(
          "REPRODUCIBILITY FAILURE: SHA256SUMS.unsigned.txt differs byte-for-byte between Build A and Build B",
        );
      } else {
        manifestVerified = true;
      }
    }
  }

  for (const abi of REQUIRED_ABIS) {
    const fileName = `foss-${abi}-unsigned.apk`;
    for (const [label, dir] of [
      ["build_A", dirA],
      ["build_B", dirB],
    ]) {
      const apkPath = path.join(dir, fileName);
      if (fs.existsSync(apkPath)) {
        const audit = auditApkFile(apkPath, abi, maxApkBytes);
        if (label === "build_A") {
          apkAudits[abi] = audit;
        }
        if (!audit.ok) {
          apkErrors.push(...audit.errors.map((e) => `[${label}] ${e}`));
        }
      }
    }
  }

  const errors = [...staticAudit.errors, ...digestCheck.errors, ...manifestErrors, ...apkErrors];
  return { ok: errors.length === 0, staticAudit, digestCheck, apkAudits, manifestVerified, errors };
}

function runDualDockerReproVerification(repoRoot, options) {
  const keylessCheck = assertKeylessFossEnvironment(process.env);
  if (!keylessCheck.ok) {
    return { ok: false, staticAudit: null, digestCheck: null, errors: keylessCheck.errors };
  }

  const imageTag = options.imageTag;
  const sourceDateEpoch =
    process.env.SOURCE_DATE_EPOCH ||
    execFileSync("git", ["log", "-1", "--format=%ct"], {
      cwd: repoRoot,
      encoding: "utf8",
    }).trim();

  if (!/^\d+$/.test(sourceDateEpoch)) {
    throw new Error(`Invalid SOURCE_DATE_EPOCH: "${sourceDateEpoch}"`);
  }

  const staticAudit = auditNoCiSigningKeys(repoRoot);
  if (!staticAudit.ok) {
    return { ok: false, staticAudit, digestCheck: null, errors: staticAudit.errors };
  }

  if (!options.skipDockerBuild) {
    console.log(`--- Building hermetic APK builder image (${imageTag}) ---`);
    execFileSync(
      "docker",
      [
        "build",
        "-f",
        path.join(".ci", "reproducible-apk", "Dockerfile"),
        "-t",
        imageTag,
        ".",
      ],
      { cwd: repoRoot, stdio: "inherit" },
    );
  }

  const autoCreatedOutRoot = !options.outRoot;
  const outRoot =
    options.outRoot || fs.mkdtempSync(path.join(os.tmpdir(), "pca-repro-apk-"));
  const dirA = path.join(outRoot, "build_a");
  const dirB = path.join(outRoot, "build_b");
  fs.mkdirSync(dirA, { recursive: true });
  fs.mkdirSync(dirB, { recursive: true });

  const runContainer = (label, hostname, srcMount, outDir) => {
    console.log(
      `--- Running ${label} (--network=none, --cap-drop=ALL, hostname=${hostname}, src=${srcMount}) ---`,
    );
    execFileSync(
      "docker",
      [
        "run",
        "--rm",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--memory=4g",
        "--memory-swap=6g",
        "--cpus=2",
        "--hostname",
        hostname,
        "-e",
        `PCA_SRC_DIR=${srcMount}`,
        "-e",
        "PCA_OUT_DIR=/out",
        "-e",
        "PCA_REPRODUCIBLE_FOSS_MODE=1",
        "-e",
        `PCA_SPARK_BUILD_MODE=${options.sparkBuildMode}`,
        "-e",
        `SOURCE_DATE_EPOCH=${sourceDateEpoch}`,
        "-v",
        `${repoRoot}:${srcMount}:ro`,
        "-v",
        `${outDir}:/out`,
        imageTag,
      ],
      { cwd: repoRoot, stdio: "inherit" },
    );
  };

  const maxApkBytes = options.sparkBuildMode === "offline" ? MAX_APK_BYTES : MAX_SPARK_APK_BYTES;

  try {
    // Run strictly sequentially to bound RAM/CPU and prove wall-clock independence (2s offset).
    runContainer("build_A", "repro-build-a", "/src-run-a", dirA);
    sleepSyncMs(2000);
    runContainer("build_B", "repro-build-b", "/src-run-b", dirB);

    return {
      ...verifyTwoDirs(repoRoot, dirA, dirB, { requireManifest: true, maxApkBytes }),
      outRoot,
      dirA,
      dirB,
      sourceDateEpoch,
      maxApkBytes,
    };
  } finally {
    if (autoCreatedOutRoot) {
      fs.rmSync(outRoot, { recursive: true, force: true });
    }
  }
}

function parseCliArgs(argv) {
  let auditStaticOnly = false;
  let verifyDirs = null;
  let imageTag = "pca-reproducible-apk:slice54d";
  let skipDockerBuild = false;
  let outRoot = null;
  let sparkBuildMode = "offline";

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--audit-static-only") {
      auditStaticOnly = true;
    } else if (arg === "--verify-dirs") {
      if (i + 2 >= argv.length) throw new Error("--verify-dirs requires <dirA> <dirB>");
      verifyDirs = [path.resolve(argv[++i]), path.resolve(argv[++i])];
    } else if (arg === "--image") {
      if (i + 1 >= argv.length) throw new Error("--image requires an image tag");
      imageTag = argv[++i];
    } else if (arg === "--spark-mode") {
      if (i + 1 >= argv.length) throw new Error("--spark-mode requires offline|regtest");
      const mode = argv[++i];
      if (mode !== "offline" && mode !== "regtest") {
        throw new Error(`--spark-mode only permits 'offline' or 'regtest' in keyless GC5-09 verification (got '${mode}')`);
      }
      sparkBuildMode = mode;
    } else if (arg === "--skip-docker-build") {
      skipDockerBuild = true;
    } else if (arg === "--out-root") {
      if (i + 1 >= argv.length) throw new Error("--out-root requires a directory path");
      outRoot = path.resolve(argv[++i]);
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return { auditStaticOnly, verifyDirs, imageTag, skipDockerBuild, outRoot, sparkBuildMode };
}

const isMain =
  Boolean(process.argv[1]) &&
  (process.platform === "win32"
    ? fileURLToPath(import.meta.url).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
    : fileURLToPath(import.meta.url) === path.resolve(process.argv[1]));

if (isMain) {
  try {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    const opts = parseCliArgs(process.argv.slice(2));

    const keylessRes = assertKeylessFossEnvironment(process.env);
    if (!keylessRes.ok) {
      for (const err of keylessRes.errors) console.error(`FATAL: ${err}`);
      process.exit(1);
    }

    if (opts.auditStaticOnly) {
      const res = auditNoCiSigningKeys(repoRoot);
      if (!res.ok) {
        for (const err of res.errors) console.error(`FATAL: ${err}`);
        process.exit(1);
      }
      console.log(
        `PASS [GC5-09 static audit]: 0 CI signing keys/secrets, digest-pinned Dockerfile, Gradle SHA-256 pin, Zero-GPS & unsigned FOSS config verified (${res.scannedCount} files scanned)`,
      );
      process.exit(0);
    }

    const maxApkBytes = opts.sparkBuildMode === "offline" ? MAX_APK_BYTES : MAX_SPARK_APK_BYTES;
    const budgetMiB = Math.round(maxApkBytes / (1024 * 1024));

    const res = opts.verifyDirs
      ? verifyTwoDirs(repoRoot, opts.verifyDirs[0], opts.verifyDirs[1], { maxApkBytes })
      : runDualDockerReproVerification(repoRoot, opts);

    if (!res.ok) {
      for (const err of res.errors) console.error(`FATAL: ${err}`);
      process.exit(1);
    }

    for (const abi of REQUIRED_ABIS) {
      const d = res.digestCheck.digests[abi];
      const a = res.apkAudits?.[abi];
      const mib = (d.bytesA / (1024 * 1024)).toFixed(2);
      const dexInfo = a ? `, ${a.dexCount} DEX scanned, ${a.elfFormat} 17/0 exports` : "";
      console.log(
        `PASS [GC5-09 ${abi}]: SHA-256(A) == SHA-256(B) == ${d.shaA} (${mib} MiB <= ${budgetMiB} MiB, 0 GMS/FCM, unsigned${dexInfo})`,
      );
    }
    if (res.manifestVerified) {
      console.log("PASS [GC5-09 manifest]: SHA256SUMS.unsigned.txt byte-for-byte identical across Build A & Build B");
    }
    process.exit(0);
  } catch (err) {
    console.error(`FATAL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
