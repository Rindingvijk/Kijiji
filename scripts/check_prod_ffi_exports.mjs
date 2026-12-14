#!/usr/bin/env node
/**
 * Project_Communty_App — Cross-Platform Production FFI Export-Table Auditor
 * Closes QA-FT2-06, SEC-P4S6-SPEC-07, SEC-P4S6-SPEC-10.
 *
 * Pure zero-dependency Node.js ESM parser for genuine linker dynamic export tables:
 *   - Windows PE32 / PE32+ (.dll): IMAGE_EXPORT_DIRECTORY (strict non-BSS rvaToOffset)
 *   - Linux ELF64 / ELF32 (.so): SHT_DYNSYM + SHT_STRTAB (BigInt bounds, STB_GLOBAL|WEAK|GNU_UNIQUE)
 *   - macOS Mach-O 64-bit & Universal Fat (.dylib): LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO(_ONLY)
 *     + LC_SYMTAB fallback, verifying EVERY Fat slice independently.
 *
 * Enforces the exact 17 live production `pca_runtime_*` exports, 0 of the 4 forbidden
 * `test-ffi-harness` exports, and 0 undeclared `pca_runtime_*` exports.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const REQUIRED_PROD_EXPORTS = Object.freeze([
  "pca_runtime_alloc_bytes",
  "pca_runtime_free_bytes",
  "pca_runtime_free_string",
  "pca_runtime_new",
  "pca_runtime_provision_native",
  "pca_runtime_get_backup_words_json",
  "pca_runtime_complete_backup_quiz",
  "pca_runtime_provision_shop",
  "pca_runtime_get_shop_backup_words_json",
  "pca_runtime_complete_shop_backup_quiz",
  "pca_runtime_dispatch_json",
  "pca_runtime_query_wallet_snapshot_json",
  "pca_runtime_query_townsquare_feed_json",
  "pca_runtime_query_profile_state_json",
  "pca_runtime_query_private_dms_json",
  "pca_runtime_query_market_listings_json",
  "pca_runtime_drop",
]);

export const FORBIDDEN_TEST_EXPORTS = Object.freeze([
  "pca_runtime_new_with_virtual_clock",
  "pca_runtime_advance_virtual_clock",
  "pca_runtime_credit_settled_receive_for_test",
  "pca_runtime_set_settlement_mode_for_test",
]);

const REQUIRED_PROD_SET = new Set(REQUIRED_PROD_EXPORTS);
const FORBIDDEN_TEST_SET = new Set(FORBIDDEN_TEST_EXPORTS);
const FORBIDDEN_NAME_PATTERN = /(_for_test|_virtual_clock|_test_harness)/i;

const MAX_SYMBOL_NAME_BYTES = 1024;
const MAX_PE_FUNCTIONS = 1_000_000;
const MAX_PE_NAMES = 1_000_000;
const MAX_ELF_SECTIONS = 1_000_000n;
const MAX_ELF_SYMBOLS = 1_000_000n;
const MAX_FAT_ARCH = 16;
const MAX_TRIE_NODES = 200_000;
const MAX_ULEB128_BYTES = 10;

const CANDIDATE_FILENAMES = Object.freeze([
  "app_runtime.dll",
  "libapp_runtime.so",
  "libapp_runtime.dylib",
]);

function readU16(buf, offset, isLE) {
  if (offset < 0 || offset + 2 > buf.length) {
    throw new Error(`Out-of-bounds u16 read at offset ${offset} (len ${buf.length})`);
  }
  return isLE ? buf.readUInt16LE(offset) : buf.readUInt16BE(offset);
}

function readU32(buf, offset, isLE) {
  if (offset < 0 || offset + 4 > buf.length) {
    throw new Error(`Out-of-bounds u32 read at offset ${offset} (len ${buf.length})`);
  }
  return isLE ? buf.readUInt32LE(offset) : buf.readUInt32BE(offset);
}

function readU64BigInt(buf, offset, isLE) {
  if (offset < 0 || offset + 8 > buf.length) {
    throw new Error(`Out-of-bounds u64 read at offset ${offset} (len ${buf.length})`);
  }
  return isLE ? buf.readBigUInt64LE(offset) : buf.readBigUInt64BE(offset);
}

function toSafeNumber(bigVal, maxInclusive, label) {
  if (bigVal < 0n || bigVal > BigInt(Number.MAX_SAFE_INTEGER) || bigVal > BigInt(maxInclusive)) {
    throw new Error(`${label} (${bigVal.toString()}) exceeds safe bounds (${maxInclusive})`);
  }
  return Number(bigVal);
}

function readBoundedCString(buf, startOff, endOff, label, maxBytes = MAX_SYMBOL_NAME_BYTES) {
  if (startOff < 0 || endOff > buf.length || startOff >= endOff) {
    throw new Error(`${label} start offset ${startOff} out of bounds [0, ${endOff})`);
  }
  const scanLimit = Math.min(endOff, startOff + maxBytes + 1);
  let nulIdx = -1;
  for (let i = startOff; i < scanLimit; i++) {
    if (buf[i] === 0) {
      nulIdx = i;
      break;
    }
  }
  if (nulIdx === -1) {
    throw new Error(`${label} at offset ${startOff} exceeds ${maxBytes}-byte cap or lacks NUL terminator`);
  }
  const byteLen = nulIdx - startOff;
  if (byteLen > maxBytes) {
    throw new Error(`${label} length ${byteLen} exceeds ${maxBytes}-byte cap`);
  }
  return {
    text: buf.subarray(startOff, nulIdx).toString("utf8"),
    nextOff: nulIdx + 1,
    byteLen,
  };
}

/**
 * Parse Windows PE32 / PE32+ IMAGE_EXPORT_DIRECTORY.
 * Enforces SEC-P4S6-SPEC-07 & SEC-P4S6-SPEC-10 strict non-BSS rvaToOffset and bounds.
 */
function parsePeExports(buf) {
  if (buf.length < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) {
    throw new Error("Invalid PE DOS header magic");
  }

  const eLfanew = buf.readUInt32LE(0x3c);
  if (eLfanew < 0x40 || eLfanew + 24 > buf.length) {
    throw new Error(`Invalid PE e_lfanew (${eLfanew}); must be >= 0x40 and within buffer`);
  }
  if (buf.readUInt32LE(eLfanew) !== 0x00004550) {
    throw new Error("Missing PE\\0\\0 signature at e_lfanew");
  }

  const coffOff = eLfanew + 4;
  const numberOfSections = buf.readUInt16LE(coffOff + 2);
  const sizeOfOptionalHeader = buf.readUInt16LE(coffOff + 16);
  if (numberOfSections < 1) {
    throw new Error("PE binary has 0 sections");
  }

  const optOff = coffOff + 20;
  if (sizeOfOptionalHeader < 104 || optOff + sizeOfOptionalHeader > buf.length) {
    throw new Error(`Invalid PE optional header size (${sizeOfOptionalHeader})`);
  }

  const optMagic = buf.readUInt16LE(optOff);
  let format;
  let numRvaOff;
  let dataDirOff;
  if (optMagic === 0x020b) {
    format = "PE32+";
    if (sizeOfOptionalHeader < 120) {
      throw new Error(`PE32+ optional header too small (${sizeOfOptionalHeader} < 120)`);
    }
    numRvaOff = optOff + 108;
    dataDirOff = optOff + 112;
  } else if (optMagic === 0x010b) {
    format = "PE32";
    numRvaOff = optOff + 92;
    dataDirOff = optOff + 96;
  } else {
    throw new Error(`Unsupported PE optional header magic 0x${optMagic.toString(16)}`);
  }

  const numberOfRvaAndSizes = buf.readUInt32LE(numRvaOff);
  if (numberOfRvaAndSizes < 1) {
    throw new Error("PE optional header has 0 data directories");
  }

  const exportDirRva = buf.readUInt32LE(dataDirOff);
  const exportDirSize = buf.readUInt32LE(dataDirOff + 4);
  if (exportDirRva === 0) {
    throw new Error("PE IMAGE_DIRECTORY_ENTRY_EXPORT RVA is 0 (no export table)");
  }
  if (exportDirSize < 40) {
    throw new Error(`PE exportDirSize (${exportDirSize}) is < 40 bytes`);
  }
  if (BigInt(exportDirRva) + BigInt(exportDirSize) > 0xffffffffn) {
    throw new Error("PE exportDirRva + exportDirSize overflows u32");
  }

  const secTableOff = optOff + sizeOfOptionalHeader;
  const secTableEnd = secTableOff + numberOfSections * 40;
  if (secTableEnd > buf.length) {
    throw new Error("PE section table extends beyond buffer");
  }

  const sections = [];
  for (let i = 0; i < numberOfSections; i++) {
    const off = secTableOff + i * 40;
    const virtualSize = buf.readUInt32LE(off + 8);
    const virtualAddress = buf.readUInt32LE(off + 12);
    const sizeOfRawData = buf.readUInt32LE(off + 16);
    const pointerToRawData = buf.readUInt32LE(off + 20);
    sections.push({ virtualSize, virtualAddress, sizeOfRawData, pointerToRawData });
  }

  /**
   * Strict non-BSS rvaToOffset (SEC-P4S6-SPEC-07):
   * MUST satisfy rva >= virtualAddress && (rva - virtualAddress) < sizeOfRawData
   * AND pointerToRawData + (rva - virtualAddress) + neededBytes <= buf.length.
   * NEVER uses max(virtualSize, sizeOfRawData).
   */
  function rvaToOffset(rva, neededBytes = 1) {
    for (const sec of sections) {
      if (sec.sizeOfRawData === 0) continue;
      if (rva >= sec.virtualAddress) {
        const delta = rva - sec.virtualAddress;
        if (delta < sec.sizeOfRawData && delta + neededBytes <= sec.sizeOfRawData) {
          const fileOff = sec.pointerToRawData + delta;
          const sectionRawEnd = sec.pointerToRawData + sec.sizeOfRawData;
          if (
            fileOff >= 0 &&
            fileOff < buf.length &&
            fileOff + neededBytes <= buf.length &&
            sectionRawEnd <= buf.length
          ) {
            return { offset: fileOff, sectionRawEnd };
          }
          throw new Error(
            `PE RVA 0x${rva.toString(16)} maps to file offset ${fileOff} outside buffer (${buf.length})`,
          );
        }
      }
    }
    throw new Error(
      `PE RVA 0x${rva.toString(16)} (need ${neededBytes} B) is unmapped or falls in zero-padded BSS beyond sizeOfRawData`,
    );
  }

  const expOff = rvaToOffset(exportDirRva, 40).offset;
  const numberOfFunctions = buf.readUInt32LE(expOff + 20);
  const numberOfNames = buf.readUInt32LE(expOff + 24);
  const addressOfFunctionsRva = buf.readUInt32LE(expOff + 28);
  const addressOfNamesRva = buf.readUInt32LE(expOff + 32);
  const addressOfNameOrdinalsRva = buf.readUInt32LE(expOff + 36);

  if (numberOfFunctions > MAX_PE_FUNCTIONS) {
    throw new Error(`PE numberOfFunctions (${numberOfFunctions}) exceeds cap (${MAX_PE_FUNCTIONS})`);
  }
  if (numberOfNames > MAX_PE_NAMES) {
    throw new Error(`PE numberOfNames (${numberOfNames}) exceeds cap (${MAX_PE_NAMES})`);
  }

  const exports = new Set();
  const forwardedExports = new Set();

  if (numberOfNames === 0) {
    return { format, slices: [{ label: format, exports, forwardedExports }] };
  }

  if (
    numberOfFunctions === 0 ||
    addressOfFunctionsRva === 0 ||
    addressOfNamesRva === 0 ||
    addressOfNameOrdinalsRva === 0
  ) {
    throw new Error("PE export directory has non-zero numberOfNames with missing RVA tables");
  }

  const funcsOff = rvaToOffset(addressOfFunctionsRva, numberOfFunctions * 4).offset;
  const namesOff = rvaToOffset(addressOfNamesRva, numberOfNames * 4).offset;
  const ordinalsOff = rvaToOffset(addressOfNameOrdinalsRva, numberOfNames * 2).offset;

  for (let i = 0; i < numberOfNames; i++) {
    const ordinal = buf.readUInt16LE(ordinalsOff + i * 2);
    if (ordinal >= numberOfFunctions) {
      throw new Error(
        `PE export ordinal ${ordinal} at index ${i} >= numberOfFunctions (${numberOfFunctions})`,
      );
    }
    const funcEntryOff = funcsOff + ordinal * 4;
    if (funcEntryOff + 4 > buf.length) {
      throw new Error(`PE AddressOfFunctions entry ${ordinal} overflows buffer`);
    }
    const funcRva = buf.readUInt32LE(funcEntryOff);

    const nameRva = buf.readUInt32LE(namesOff + i * 4);
    const { offset: nameOff, sectionRawEnd } = rvaToOffset(nameRva, 1);
    const { text: symName } = readBoundedCString(
      buf,
      nameOff,
      sectionRawEnd,
      `PE export name[${i}]`,
      MAX_SYMBOL_NAME_BYTES,
    );

    if (funcRva >= exportDirRva && funcRva < exportDirRva + exportDirSize) {
      forwardedExports.add(symName);
    }
    if (symName.length > 0) {
      exports.add(symName);
    }
  }

  return { format, slices: [{ label: format, exports, forwardedExports }] };
}

/**
 * Parse Linux ELF64 / ELF32 SHT_DYNSYM + SHT_STRTAB.
 * Enforces SEC-P4S6-SPEC-10 BigInt bounds, single SHT_DYNSYM, sh_size % sh_entsize === 0,
 * and STB_GLOBAL(1) | STB_WEAK(2) | STB_GNU_UNIQUE(10) filtering.
 */
function parseElfExports(buf) {
  if (buf.length < 52) {
    throw new Error("ELF buffer too small (< 52 bytes)");
  }
  const eiClass = buf[4];
  const eiData = buf[5];
  if (eiClass !== 1 && eiClass !== 2) {
    throw new Error(`Unsupported ELF EI_CLASS (${eiClass})`);
  }
  if (eiData !== 1 && eiData !== 2) {
    throw new Error(`Unsupported ELF EI_DATA (${eiData})`);
  }
  const is64 = eiClass === 2;
  const isLE = eiData === 1;
  const format = is64 ? "ELF64" : "ELF32";
  const bufLenBig = BigInt(buf.length);

  if (is64 && buf.length < 64) {
    throw new Error("ELF64 header truncated (< 64 bytes)");
  }

  const eShoff = is64 ? readU64BigInt(buf, 40, isLE) : BigInt(readU32(buf, 32, isLE));
  const eShentsize = is64 ? readU16(buf, 58, isLE) : readU16(buf, 46, isLE);
  const eShnumRaw = is64 ? readU16(buf, 60, isLE) : readU16(buf, 48, isLE);
  const minShdrSize = is64 ? 64 : 40;

  if (eShoff === 0n) {
    throw new Error("ELF e_shoff is 0 (missing section header table)");
  }
  if (eShentsize < minShdrSize) {
    throw new Error(`ELF e_shentsize (${eShentsize}) < minimum (${minShdrSize})`);
  }

  let eShnumBig;
  if (eShnumRaw === 0) {
    const sh0End = eShoff + BigInt(eShentsize);
    if (sh0End > bufLenBig) {
      throw new Error("ELF extended section header 0 overflows buffer");
    }
    const sh0Off = toSafeNumber(eShoff, buf.length, "ELF e_shoff");
    eShnumBig = is64
      ? readU64BigInt(buf, sh0Off + 32, isLE)
      : BigInt(readU32(buf, sh0Off + 20, isLE));
  } else {
    eShnumBig = BigInt(eShnumRaw);
  }

  if (eShnumBig < 1n || eShnumBig > MAX_ELF_SECTIONS) {
    throw new Error(`ELF section count (${eShnumBig.toString()}) out of bounds`);
  }
  const shTableBytes = eShnumBig * BigInt(eShentsize);
  if (eShoff + shTableBytes > bufLenBig) {
    throw new Error("ELF section header table extends beyond buffer");
  }

  const shTableOff = toSafeNumber(eShoff, buf.length, "ELF e_shoff");
  const shCount = Number(eShnumBig);
  const sections = [];

  for (let i = 0; i < shCount; i++) {
    const off = shTableOff + i * eShentsize;
    if (is64) {
      sections.push({
        shType: readU32(buf, off + 4, isLE),
        shOffset: readU64BigInt(buf, off + 24, isLE),
        shSize: readU64BigInt(buf, off + 32, isLE),
        shLink: readU32(buf, off + 40, isLE),
        shEntsize: readU64BigInt(buf, off + 56, isLE),
      });
    } else {
      sections.push({
        shType: readU32(buf, off + 4, isLE),
        shOffset: BigInt(readU32(buf, off + 16, isLE)),
        shSize: BigInt(readU32(buf, off + 20, isLE)),
        shLink: readU32(buf, off + 24, isLE),
        shEntsize: BigInt(readU32(buf, off + 36, isLE)),
      });
    }
  }

  // Strictly ONE SHT_DYNSYM (sh_type === 11) per SEC-P4S6-SPEC-10
  const dynsymSections = sections.filter((s) => s.shType === 11);
  if (dynsymSections.length !== 1) {
    throw new Error(
      `ELF must contain strictly 1 SHT_DYNSYM section, found ${dynsymSections.length}`,
    );
  }

  const dynsym = dynsymSections[0];
  const minSymSize = is64 ? 24n : 16n;
  if (dynsym.shEntsize === 0n || dynsym.shEntsize < minSymSize) {
    throw new Error(
      `ELF SHT_DYNSYM sh_entsize (${dynsym.shEntsize.toString()}) < minimum (${minSymSize.toString()})`,
    );
  }
  if (dynsym.shSize % dynsym.shEntsize !== 0n) {
    throw new Error(
      `ELF SHT_DYNSYM sh_size (${dynsym.shSize.toString()}) is not a multiple of sh_entsize (${dynsym.shEntsize.toString()})`,
    );
  }
  if (dynsym.shOffset + dynsym.shSize > bufLenBig) {
    throw new Error("ELF SHT_DYNSYM extends beyond buffer");
  }

  const symCountBig = dynsym.shSize / dynsym.shEntsize;
  if (symCountBig > MAX_ELF_SYMBOLS) {
    throw new Error(`ELF SHT_DYNSYM entry count (${symCountBig.toString()}) exceeds cap`);
  }

  if (dynsym.shLink >= sections.length) {
    throw new Error(`ELF SHT_DYNSYM sh_link (${dynsym.shLink}) out of section table range`);
  }
  const dynstr = sections[dynsym.shLink];
  if (dynstr.shType !== 3) {
    throw new Error(
      `ELF SHT_DYNSYM sh_link section ${dynsym.shLink} is sh_type=${dynstr.shType}, expected SHT_STRTAB (3)`,
    );
  }
  if (dynstr.shSize === 0n || dynstr.shOffset + dynstr.shSize > bufLenBig) {
    throw new Error("ELF .dynstr (SHT_STRTAB) is empty or extends beyond buffer");
  }

  const dynsymOff = toSafeNumber(dynsym.shOffset, buf.length, "ELF dynsym sh_offset");
  const dynsymEntsize = toSafeNumber(dynsym.shEntsize, buf.length, "ELF dynsym sh_entsize");
  const dynstrOff = toSafeNumber(dynstr.shOffset, buf.length, "ELF dynstr sh_offset");
  const dynstrSize = toSafeNumber(dynstr.shSize, buf.length, "ELF dynstr sh_size");
  const dynstrEnd = dynstrOff + dynstrSize;
  const symCount = Number(symCountBig);

  const exports = new Set();
  for (let i = 0; i < symCount; i++) {
    const off = dynsymOff + i * dynsymEntsize;
    const stName = readU32(buf, off, isLE);
    const stInfo = is64 ? buf[off + 4] : buf[off + 12];
    const stOther = is64 ? buf[off + 5] : buf[off + 13];
    const stShndx = is64 ? readU16(buf, off + 6, isLE) : readU16(buf, off + 14, isLE);

    if (stShndx === 0) continue; // SHN_UNDEF (imported, not exported)

    const binding = stInfo >> 4;
    // STB_GLOBAL (1), STB_WEAK (2), STB_GNU_UNIQUE (10)
    if (binding !== 1 && binding !== 2 && binding !== 10) continue;

    const visibility = stOther & 0x3;
    // STV_DEFAULT (0), STV_PROTECTED (3); exclude STV_INTERNAL (1) and STV_HIDDEN (2)
    if (visibility !== 0 && visibility !== 3) continue;

    if (stName >= dynstrSize) {
      throw new Error(`ELF symbol[${i}] st_name (${stName}) >= .dynstr size (${dynstrSize})`);
    }
    const { text: symName } = readBoundedCString(
      buf,
      dynstrOff + stName,
      dynstrEnd,
      `ELF symbol[${i}]`,
      MAX_SYMBOL_NAME_BYTES,
    );
    if (symName.length > 0) {
      exports.add(symName);
    }
  }

  return { format, slices: [{ label: `${format}(${isLE ? "LE" : "BE"})`, exports }] };
}

function readUleb128(buf, startPos) {
  let result = 0n;
  let shift = 0n;
  let pos = startPos;
  for (let count = 0; count < MAX_ULEB128_BYTES; count++) {
    if (pos >= buf.length) {
      throw new Error(`Truncated ULEB128 at trie offset ${startPos}`);
    }
    const byte = buf[pos++];
    if (count === MAX_ULEB128_BYTES - 1 && (byte & 0xfe) !== 0) {
      throw new Error(`ULEB128 overflow (> 64 bits) at trie offset ${startPos}`);
    }
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextPos: pos };
    }
    shift += 7n;
  }
  throw new Error(`ULEB128 exceeded ${MAX_ULEB128_BYTES}-byte limit at trie offset ${startPos}`);
}

function normalizeMachOSymbol(raw) {
  return raw.startsWith("_") ? raw.slice(1) : raw;
}

function parseMachOExportTrie(trieBuf) {
  const exports = new Set();
  if (trieBuf.length === 0) {
    return exports;
  }

  const stack = [{ offset: 0, prefix: "", prefixBytes: 0 }];
  let visitedNodes = 0;

  while (stack.length > 0) {
    visitedNodes += 1;
    if (visitedNodes > MAX_TRIE_NODES) {
      throw new Error(`Mach-O export trie exceeded max visited nodes cap (${MAX_TRIE_NODES})`);
    }

    const { offset, prefix, prefixBytes } = stack.pop();
    if (offset < 0 || offset >= trieBuf.length) {
      throw new Error(`Mach-O export trie node offset ${offset} out of bounds (${trieBuf.length})`);
    }

    const termRead = readUleb128(trieBuf, offset);
    const termSize = toSafeNumber(termRead.value, trieBuf.length, "Mach-O trie terminal_size");
    let pos = termRead.nextPos;

    if (pos + termSize > trieBuf.length) {
      throw new Error(
        `Mach-O export trie terminal payload (${termSize} B at ${pos}) overflows trie (${trieBuf.length})`,
      );
    }

    if (termSize > 0) {
      const normalized = normalizeMachOSymbol(prefix);
      if (normalized.length > 0) {
        exports.add(normalized);
      }
      pos += termSize;
    }

    if (pos >= trieBuf.length) {
      throw new Error(`Mach-O export trie missing child_count byte at offset ${pos}`);
    }
    const childCount = trieBuf[pos++];

    for (let c = 0; c < childCount; c++) {
      const edge = readBoundedCString(
        trieBuf,
        pos,
        trieBuf.length,
        `Mach-O trie edge[${c}]`,
        MAX_SYMBOL_NAME_BYTES,
      );
      pos = edge.nextOff;

      const combinedBytes = prefixBytes + edge.byteLen;
      if (combinedBytes > MAX_SYMBOL_NAME_BYTES) {
        throw new Error(
          `Mach-O export trie accumulated symbol length (${combinedBytes} B) exceeds ${MAX_SYMBOL_NAME_BYTES}-byte cap`,
        );
      }

      const childOffRead = readUleb128(trieBuf, pos);
      pos = childOffRead.nextPos;
      const childOff = toSafeNumber(childOffRead.value, trieBuf.length - 1, "Mach-O trie child_offset");

      stack.push({
        offset: childOff,
        prefix: prefix + edge.text,
        prefixBytes: combinedBytes,
      });
    }
  }

  return exports;
}

/**
 * Parse a single Thin 64-bit Mach-O slice honoring LE/BE magic.
 */
function parseMachOThin64(sliceBuf, sliceLabel) {
  if (sliceBuf.length < 32) {
    throw new Error(`Mach-O slice "${sliceLabel}" too small (${sliceBuf.length} < 32 bytes)`);
  }

  let isLE;
  if (sliceBuf.readUInt32LE(0) === 0xfeedfacf) {
    isLE = true;
  } else if (sliceBuf.readUInt32BE(0) === 0xfeedfacf) {
    isLE = false;
  } else {
    throw new Error(
      `Unsupported Mach-O magic in "${sliceLabel}": 0x${sliceBuf.readUInt32BE(0).toString(16)}`,
    );
  }

  const cputype = readU32(sliceBuf, 4, isLE);
  const ncmds = readU32(sliceBuf, 16, isLE);
  const sizeofcmds = readU32(sliceBuf, 20, isLE);
  const cmdsEnd = 32 + sizeofcmds;
  if (cmdsEnd > sliceBuf.length) {
    throw new Error(
      `Mach-O "${sliceLabel}" load commands (32 + ${sizeofcmds}) overflow slice (${sliceBuf.length})`,
    );
  }

  let exportTrie = null;
  let symtab = null;
  let dysymtab = null;

  let cursor = 32;
  for (let i = 0; i < ncmds; i++) {
    if (cursor + 8 > cmdsEnd) {
      throw new Error(`Mach-O "${sliceLabel}" load command ${i} truncated`);
    }
    const cmd = readU32(sliceBuf, cursor, isLE);
    const cmdsize = readU32(sliceBuf, cursor + 4, isLE);
    if (cmdsize < 8 || cursor + cmdsize > cmdsEnd) {
      throw new Error(`Mach-O "${sliceLabel}" load command ${i} has invalid cmdsize ${cmdsize}`);
    }

    if (cmd === 0x80000033) {
      // LC_DYLD_EXPORTS_TRIE
      if (cmdsize < 16) {
        throw new Error(`Mach-O "${sliceLabel}" LC_DYLD_EXPORTS_TRIE cmdsize < 16`);
      }
      exportTrie = {
        off: readU32(sliceBuf, cursor + 8, isLE),
        size: readU32(sliceBuf, cursor + 12, isLE),
      };
    } else if (cmd === 0x22 || cmd === 0x80000022) {
      // LC_DYLD_INFO / LC_DYLD_INFO_ONLY
      if (cmdsize < 48) {
        throw new Error(`Mach-O "${sliceLabel}" LC_DYLD_INFO cmdsize < 48`);
      }
      const expOff = readU32(sliceBuf, cursor + 40, isLE);
      const expSize = readU32(sliceBuf, cursor + 44, isLE);
      if (!exportTrie && expSize > 0) {
        exportTrie = { off: expOff, size: expSize };
      }
    } else if (cmd === 0x02) {
      // LC_SYMTAB
      if (cmdsize < 24) {
        throw new Error(`Mach-O "${sliceLabel}" LC_SYMTAB cmdsize < 24`);
      }
      symtab = {
        symoff: readU32(sliceBuf, cursor + 8, isLE),
        nsyms: readU32(sliceBuf, cursor + 12, isLE),
        stroff: readU32(sliceBuf, cursor + 16, isLE),
        strsize: readU32(sliceBuf, cursor + 20, isLE),
      };
    } else if (cmd === 0x0b) {
      // LC_DYSYMTAB
      if (cmdsize < 80) {
        throw new Error(`Mach-O "${sliceLabel}" LC_DYSYMTAB cmdsize < 80`);
      }
      dysymtab = {
        iextdefsym: readU32(sliceBuf, cursor + 16, isLE),
        nextdefsym: readU32(sliceBuf, cursor + 20, isLE),
      };
    }

    cursor += cmdsize;
  }

  const label = `${sliceLabel}(cpu=0x${cputype.toString(16)},${isLE ? "LE" : "BE"})`;

  if (exportTrie && exportTrie.size > 0) {
    const trieEnd = BigInt(exportTrie.off) + BigInt(exportTrie.size);
    if (trieEnd > BigInt(sliceBuf.length)) {
      throw new Error(`Mach-O "${label}" export trie extends beyond slice`);
    }
    const trieBuf = sliceBuf.subarray(exportTrie.off, exportTrie.off + exportTrie.size);
    return { label, exports: parseMachOExportTrie(trieBuf) };
  }

  if (symtab) {
    const sliceLenBig = BigInt(sliceBuf.length);
    const symBytes = BigInt(symtab.nsyms) * 16n;
    if (BigInt(symtab.symoff) + symBytes > sliceLenBig) {
      throw new Error(`Mach-O "${label}" LC_SYMTAB nlist_64 table overflows slice`);
    }
    if (BigInt(symtab.stroff) + BigInt(symtab.strsize) > sliceLenBig) {
      throw new Error(`Mach-O "${label}" LC_SYMTAB string table overflows slice`);
    }

    let startIdx = 0;
    let endIdx = symtab.nsyms;
    if (dysymtab) {
      if (BigInt(dysymtab.iextdefsym) + BigInt(dysymtab.nextdefsym) > BigInt(symtab.nsyms)) {
        throw new Error(`Mach-O "${label}" LC_DYSYMTAB extdef range exceeds nsyms`);
      }
      startIdx = dysymtab.iextdefsym;
      endIdx = dysymtab.iextdefsym + dysymtab.nextdefsym;
    }

    const exports = new Set();
    const strEnd = symtab.stroff + symtab.strsize;
    for (let i = startIdx; i < endIdx; i++) {
      const nlistOff = symtab.symoff + i * 16;
      const nStrx = readU32(sliceBuf, nlistOff, isLE);
      const nType = sliceBuf[nlistOff + 4];
      const isExt = (nType & 0x01) !== 0; // N_EXT
      const isPext = (nType & 0x10) !== 0; // N_PEXT (private external)
      const isUndf = (nType & 0x0e) === 0; // N_UNDF
      const isStab = (nType & 0xe0) !== 0; // N_STAB (debug symbol)
      if (!isExt || isPext || isUndf || isStab) continue;

      if (nStrx >= symtab.strsize) {
        throw new Error(`Mach-O "${label}" n_strx (${nStrx}) >= strsize (${symtab.strsize})`);
      }
      const { text: rawName } = readBoundedCString(
        sliceBuf,
        symtab.stroff + nStrx,
        strEnd,
        `Mach-O symtab[${i}]`,
        MAX_SYMBOL_NAME_BYTES,
      );
      const normalized = normalizeMachOSymbol(rawName);
      if (normalized.length > 0) {
        exports.add(normalized);
      }
    }
    return { label, exports };
  }

  throw new Error(`Mach-O "${label}" lacks both export trie and LC_SYMTAB`);
}

function parseMachOFat(buf) {
  if (buf.length < 8) {
    throw new Error("Mach-O Fat binary truncated (< 8 bytes)");
  }
  const magicBE = buf.readUInt32BE(0);
  const isFat64 = magicBE === 0xcafebabf;
  const nfatArch = buf.readUInt32BE(4);

  // Reject Java .class (0xCAFEBABE + minor/major version >= 45 -> nfatArch > 16) and empty fat files
  if (nfatArch < 1 || nfatArch > MAX_FAT_ARCH) {
    throw new Error(
      `Invalid Mach-O Universal Fat nfat_arch (${nfatArch}); must be in [1, ${MAX_FAT_ARCH}] (rejects Java .class / corrupt fat header)`,
    );
  }

  const archEntrySize = isFat64 ? 32 : 20;
  const fatHeaderEnd = 8 + nfatArch * archEntrySize;
  if (fatHeaderEnd > buf.length) {
    throw new Error("Mach-O Universal Fat header extends beyond buffer");
  }

  const bufLenBig = BigInt(buf.length);
  const slices = [];

  for (let i = 0; i < nfatArch; i++) {
    const entryOff = 8 + i * archEntrySize;
    const sliceOffBig = isFat64
      ? readU64BigInt(buf, entryOff + 8, false)
      : BigInt(buf.readUInt32BE(entryOff + 8));
    const sliceSizeBig = isFat64
      ? readU64BigInt(buf, entryOff + 16, false)
      : BigInt(buf.readUInt32BE(entryOff + 12));

    if (sliceSizeBig < 32n) {
      throw new Error(`Mach-O Fat slice[${i}] size (${sliceSizeBig.toString()}) < 32 bytes`);
    }
    if (sliceOffBig < BigInt(fatHeaderEnd)) {
      throw new Error(
        `Mach-O Fat slice[${i}] offset (${sliceOffBig.toString()}) overlaps Fat header (${fatHeaderEnd})`,
      );
    }
    if (sliceOffBig + sliceSizeBig > bufLenBig) {
      throw new Error(`Mach-O Fat slice[${i}] extends beyond buffer`);
    }

    const sliceOff = toSafeNumber(sliceOffBig, buf.length, `Mach-O Fat slice[${i}] offset`);
    const sliceSize = toSafeNumber(sliceSizeBig, buf.length, `Mach-O Fat slice[${i}] size`);
    const sliceBuf = buf.subarray(sliceOff, sliceOff + sliceSize);
    slices.push(parseMachOThin64(sliceBuf, `fat-slice[${i}]`));
  }

  return { format: isFat64 ? "MACH-O-FAT64" : "MACH-O-FAT", slices };
}

/**
 * Auto-detect binary format (PE32/PE32+, ELF32/ELF64, Mach-O 64-bit / Universal Fat)
 * and extract genuine dynamic export tables. Fail-closed on unrecognized magic or corruption.
 */
export function parseBinaryExports(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) {
    throw new Error("Binary buffer is empty or truncated (< 4 bytes)");
  }

  // PE32 / PE32+ ("MZ")
  if (buf[0] === 0x4d && buf[1] === 0x5a) {
    return parsePeExports(buf);
  }

  // ELF ("\x7fELF")
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return parseElfExports(buf);
  }

  // Mach-O Universal Fat (0xCAFEBABE / 0xCAFEBABF big-endian)
  const magicBE = buf.readUInt32BE(0);
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    return parseMachOFat(buf);
  }

  // Mach-O Thin 64-bit (LE or BE 0xFEEDFACF)
  const magicLE = buf.readUInt32LE(0);
  if (magicLE === 0xfeedfacf || magicBE === 0xfeedfacf) {
    return { format: "MACH-O-64", slices: [parseMachOThin64(buf, "MACH-O-64")] };
  }

  throw new Error(
    `Unrecognized binary format magic: 0x${magicBE.toString(16).padStart(8, "0")} (expected PE, ELF, or Mach-O 64-bit)`,
  );
}

/**
 * Verify a binary buffer against the canonical 17-production / 0-test / 0-undeclared contract.
 */
export function verifyExportBuffer(buf, { expectTestHarness = false } = {}) {
  const errors = [];
  let parsed;
  try {
    parsed = parseBinaryExports(buf);
  } catch (err) {
    return {
      ok: false,
      format: "UNKNOWN",
      sliceResults: [],
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  const sliceResults = [];
  for (const slice of parsed.slices) {
    const missingRequired = REQUIRED_PROD_EXPORTS.filter((s) => !slice.exports.has(s));
    const presentTest = FORBIDDEN_TEST_EXPORTS.filter((s) => slice.exports.has(s));

    const allowedPcaSet = expectTestHarness
      ? new Set([...REQUIRED_PROD_EXPORTS, ...FORBIDDEN_TEST_EXPORTS])
      : REQUIRED_PROD_SET;

    const undeclaredPca = [];
    for (const sym of slice.exports) {
      if (sym.startsWith("pca_runtime_") && !allowedPcaSet.has(sym) && !FORBIDDEN_TEST_SET.has(sym)) {
        undeclaredPca.push(sym);
      } else if (!expectTestHarness && FORBIDDEN_NAME_PATTERN.test(sym) && !FORBIDDEN_TEST_SET.has(sym)) {
        undeclaredPca.push(sym);
      }
    }

    const sliceErrors = [];
    if (missingRequired.length > 0) {
      sliceErrors.push(
        `[${slice.label}] missing ${missingRequired.length} required production FFI export(s): ${missingRequired.join(", ")}`,
      );
    }

    if (expectTestHarness) {
      const missingTest = FORBIDDEN_TEST_EXPORTS.filter((s) => !slice.exports.has(s));
      if (missingTest.length > 0) {
        sliceErrors.push(
          `[${slice.label}] missing ${missingTest.length} expected test-ffi-harness export(s): ${missingTest.join(", ")}`,
        );
      }
    } else if (presentTest.length > 0) {
      sliceErrors.push(
        `[${slice.label}] FORBIDDEN test-ffi-harness export(s) leaked into production binary: ${presentTest.join(", ")}`,
      );
    }

    if (undeclaredPca.length > 0) {
      sliceErrors.push(
        `[${slice.label}] undeclared/forbidden pca_runtime_* or test export(s) detected: ${undeclaredPca.sort().join(", ")}`,
      );
    }

    sliceResults.push({
      label: slice.label,
      totalExports: slice.exports.size,
      pcaExports: [...slice.exports].filter((s) => s.startsWith("pca_runtime_")).sort(),
      errors: sliceErrors,
    });
    errors.push(...sliceErrors);
  }

  return {
    ok: errors.length === 0,
    format: parsed.format,
    sliceResults,
    errors,
  };
}

export function verifyExportFile(filePath, options = {}) {
  if (!fs.existsSync(filePath)) {
    return {
      ok: false,
      filePath,
      format: "MISSING",
      sliceResults: [],
      errors: [`Binary file not found: ${filePath}`],
    };
  }
  const buf = fs.readFileSync(filePath);
  const res = verifyExportBuffer(buf, options);
  return { ...res, filePath };
}

export function verifyExportDir(dirPath, options = {}) {
  const candidates = CANDIDATE_FILENAMES.map((name) => path.join(dirPath, name)).filter((p) =>
    fs.existsSync(p),
  );
  if (candidates.length === 0) {
    return {
      ok: false,
      results: [],
      errors: [
        `No production app-runtime cdylib found in "${dirPath}" (expected one of: ${CANDIDATE_FILENAMES.join(", ")})`,
      ],
    };
  }
  const results = candidates.map((filePath) => verifyExportFile(filePath, options));
  const errors = results.flatMap((r) => r.errors.map((e) => `${r.filePath}: ${e}`));
  return { ok: errors.length === 0, results, errors };
}

function parseCliArgs(argv) {
  let dir = path.join("target", "prod-verify", "debug");
  let file = null;
  let expectTestHarness = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--dir") {
      if (i + 1 >= argv.length) throw new Error("--dir requires a path argument");
      dir = argv[++i];
    } else if (arg === "--file") {
      if (i + 1 >= argv.length) throw new Error("--file requires a path argument");
      file = argv[++i];
    } else if (arg === "--expect-test-harness") {
      expectTestHarness = true;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return { dir, file, expectTestHarness };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMain) {
  try {
    const { dir, file, expectTestHarness } = parseCliArgs(process.argv.slice(2));
    const outcome = file
      ? {
          ...verifyExportFile(file, { expectTestHarness }),
          results: null,
        }
      : verifyExportDir(dir, { expectTestHarness });

    const list = file ? [outcome] : outcome.results;
    if (!outcome.ok) {
      for (const err of outcome.errors) {
        console.error(`FATAL: ${err}`);
      }
      process.exit(1);
    }

    for (const res of list) {
      const modeLabel = expectTestHarness
        ? `${REQUIRED_PROD_EXPORTS.length} prod + ${FORBIDDEN_TEST_EXPORTS.length} test-harness`
        : `${REQUIRED_PROD_EXPORTS.length} prod / 0 test-harness / 0 undeclared`;
      for (const sr of res.sliceResults) {
        console.log(
          `PASS [${res.format} / ${sr.label}]: verified ${modeLabel} FFI exports (${sr.totalExports} total dynamic exports) in ${res.filePath}`,
        );
      }
    }
    process.exit(0);
  } catch (err) {
    console.error(`FATAL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
