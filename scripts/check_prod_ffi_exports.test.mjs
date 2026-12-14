#!/usr/bin/env node
/**
 * Project_Communty_App — Deterministic Unit Tests for Cross-Platform FFI Export-Table Parser
 * Covers all 10 mandatory fixtures FFI-EXP-01..FFI-EXP-10 (QA-FT2-06, SEC-P4S6-SPEC-07, SEC-P4S6-SPEC-10).
 */

import test from "node:test";
import assert from "node:assert/strict";
import {
  REQUIRED_PROD_EXPORTS,
  FORBIDDEN_TEST_EXPORTS,
  parseBinaryExports,
  verifyExportBuffer,
} from "./check_prod_ffi_exports.mjs";

/**
 * Build a valid minimal PE32+ buffer with a real IMAGE_EXPORT_DIRECTORY in `.edata`
 * and optional decoy strings in `.rdata` outside the export table.
 */
function buildPe32PlusBuffer(exportNames, options = {}) {
  const {
    rdataDecoyStrings = [],
    eLfanew = 0x80,
    exportDirSizeOverride = null,
    corruptOrdinal = null,
    bssNameRva = false,
  } = options;

  const edataRva = 0x2000;
  const edataRawOff = 0x400;
  const rdataRva = 0x8000;

  // Build `.edata` payload:
  // [0..39] IMAGE_EXPORT_DIRECTORY (40 B)
  // [40..]  AddressOfFunctions (N * 4 B)
  //         AddressOfNames (N * 4 B)
  //         AddressOfNameOrdinals (N * 2 B)
  //         NUL-terminated ASCII/UTF-8 symbol names
  const n = exportNames.length;
  const funcsRel = 40;
  const namesRel = funcsRel + n * 4;
  const ordsRel = namesRel + n * 4;
  const stringsRel = ordsRel + n * 2;

  const encodedNames = exportNames.map((s) => Buffer.concat([Buffer.from(s, "utf8"), Buffer.from([0])]));
  const totalStringsBytes = encodedNames.reduce((acc, b) => acc + b.length, 0);
  const edataBodySize = stringsRel + totalStringsBytes;
  const edataRawSize = Math.ceil(Math.max(edataBodySize, 0x200) / 0x200) * 0x200;
  const edataBuf = Buffer.alloc(edataRawSize);

  const exportDirSize = exportDirSizeOverride ?? edataBodySize;

  // IMAGE_EXPORT_DIRECTORY fields
  edataBuf.writeUInt32LE(1, 16); // Base
  edataBuf.writeUInt32LE(n, 20); // NumberOfFunctions
  edataBuf.writeUInt32LE(n, 24); // NumberOfNames
  edataBuf.writeUInt32LE(edataRva + funcsRel, 28); // AddressOfFunctions
  edataBuf.writeUInt32LE(edataRva + namesRel, 32); // AddressOfNames
  edataBuf.writeUInt32LE(edataRva + ordsRel, 36); // AddressOfNameOrdinals

  let strCursor = stringsRel;
  for (let i = 0; i < n; i++) {
    edataBuf.writeUInt32LE(0x1000 + i * 16, funcsRel + i * 4);
    const nameRva = bssNameRva && i === 0 ? edataRva + edataRawSize + 0x100 : edataRva + strCursor;
    edataBuf.writeUInt32LE(nameRva, namesRel + i * 4);
    const ord = corruptOrdinal !== null && i === 0 ? corruptOrdinal : i;
    edataBuf.writeUInt16LE(ord, ordsRel + i * 2);
    encodedNames[i].copy(edataBuf, strCursor);
    strCursor += encodedNames[i].length;
  }

  // Optional `.rdata` section for decoy strings (or trailing bytes past `.edata` raw data for BSS test)
  const rdataPayload = Buffer.concat(
    rdataDecoyStrings.map((s) => Buffer.concat([Buffer.from(s, "utf8"), Buffer.from([0])])),
  );
  const rdataRawSize = Math.max(0x400, Math.ceil((rdataPayload.length + 1) / 0x200) * 0x200);
  const rdataRawOff = edataRawOff + edataRawSize;
  const rdataBuf = Buffer.alloc(rdataRawSize);
  rdataPayload.copy(rdataBuf, 0);

  const totalSize = rdataRawOff + rdataRawSize;
  const buf = Buffer.alloc(totalSize);

  // DOS header
  buf.writeUInt16LE(0x5a4d, 0); // "MZ"
  buf.writeUInt32LE(eLfanew, 0x3c);

  if (eLfanew >= 0x40) {
    buf.writeUInt32LE(0x00004550, eLfanew); // "PE\0\0"
    const coffOff = eLfanew + 4;
    buf.writeUInt16LE(0x8664, coffOff); // Machine: AMD64
    buf.writeUInt16LE(2, coffOff + 2); // NumberOfSections: .edata + .rdata
    const sizeOfOptionalHeader = 240;
    buf.writeUInt16LE(sizeOfOptionalHeader, coffOff + 16);

    const optOff = coffOff + 20;
    buf.writeUInt16LE(0x020b, optOff); // PE32+
    buf.writeUInt32LE(16, optOff + 108); // NumberOfRvaAndSizes
    buf.writeUInt32LE(edataRva, optOff + 112); // DataDirectory[0].VirtualAddress
    buf.writeUInt32LE(exportDirSize, optOff + 116); // DataDirectory[0].Size

    const secOff = optOff + sizeOfOptionalHeader;
    // Section 0: .edata (when bssNameRva=true, virtualSize > sizeOfRawData so nameRva falls inside BSS!)
    Buffer.from(".edata\0\0").copy(buf, secOff);
    buf.writeUInt32LE(bssNameRva ? edataRawSize + 0x1000 : edataBodySize, secOff + 8); // VirtualSize
    buf.writeUInt32LE(edataRva, secOff + 12); // VirtualAddress
    buf.writeUInt32LE(edataRawSize, secOff + 16); // SizeOfRawData
    buf.writeUInt32LE(edataRawOff, secOff + 20); // PointerToRawData

    // Section 1: .rdata
    const sec1 = secOff + 40;
    Buffer.from(".rdata\0\0").copy(buf, sec1);
    buf.writeUInt32LE(rdataRawSize, sec1 + 8);
    buf.writeUInt32LE(rdataRva, sec1 + 12);
    buf.writeUInt32LE(rdataRawSize, sec1 + 16);
    buf.writeUInt32LE(rdataRawOff, sec1 + 20);
  }

  edataBuf.copy(buf, edataRawOff);
  rdataBuf.copy(buf, rdataRawOff);
  return buf;
}

/**
 * Build a valid minimal ELF64 (LE) buffer with SHT_DYNSYM, SHT_STRTAB (.dynstr), and optional .rodata.
 */
function buildElf64Buffer(symbolSpecs, options = {}) {
  const {
    rodataStrings = [],
    duplicateDynsym = false,
    misalignDynsymSize = false,
  } = options;

  // Build .dynstr (starts with NUL byte)
  const strChunks = [Buffer.from([0])];
  let strCursor = 1;
  const entries = [{ nameOff: 0, binding: 0, visibility: 0, shndx: 0 }]; // STN_UNDEF
  for (const spec of symbolSpecs) {
    const raw = Buffer.concat([Buffer.from(spec.name, "utf8"), Buffer.from([0])]);
    strChunks.push(raw);
    entries.push({
      nameOff: strCursor,
      binding: spec.binding ?? 1, // STB_GLOBAL
      visibility: spec.visibility ?? 0, // STV_DEFAULT
      shndx: spec.shndx ?? 1, // defined in section 1
    });
    strCursor += raw.length;
  }
  const dynstrBuf = Buffer.concat(strChunks);

  // Build .dynsym (24 bytes per Elf64_Sym)
  const symEntSize = 24;
  const dynsymBuf = Buffer.alloc(entries.length * symEntSize + (misalignDynsymSize ? 7 : 0));
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const off = i * symEntSize;
    dynsymBuf.writeUInt32LE(e.nameOff, off); // st_name
    dynsymBuf[off + 4] = ((e.binding & 0xf) << 4) | 2; // st_info (STT_FUNC)
    dynsymBuf[off + 5] = e.visibility & 0x3; // st_other
    dynsymBuf.writeUInt16LE(e.shndx, off + 6); // st_shndx
  }

  const rodataBuf = Buffer.concat(
    rodataStrings.map((s) => Buffer.concat([Buffer.from(s, "utf8"), Buffer.from([0])])),
  );

  // Layout: [0..63] ELF64 Header | .dynstr | .dynsym | .rodata | Section Headers
  const dynstrOff = 64;
  const dynsymOff = dynstrOff + dynstrBuf.length;
  const rodataOff = dynsymOff + dynsymBuf.length;
  const shdrOff = Math.ceil((rodataOff + rodataBuf.length) / 8) * 8;

  // Sections: [0]=NULL, [1]=.dynstr(SHT_STRTAB=3), [2]=.dynsym(SHT_DYNSYM=11), [3]=.rodata(SHT_PROGBITS=1), optional [4]=dup SHT_DYNSYM
  const sections = [
    { type: 0, off: 0, size: 0, link: 0, entsize: 0 },
    { type: 3, off: dynstrOff, size: dynstrBuf.length, link: 0, entsize: 0 },
    { type: 11, off: dynsymOff, size: dynsymBuf.length, link: 1, entsize: symEntSize },
    { type: 1, off: rodataOff, size: rodataBuf.length, link: 0, entsize: 0 },
  ];
  if (duplicateDynsym) {
    sections.push({ type: 11, off: dynsymOff, size: dynsymBuf.length, link: 1, entsize: symEntSize });
  }

  const totalSize = shdrOff + sections.length * 64;
  const buf = Buffer.alloc(totalSize);

  // ELF64 Header
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20); // EV_CURRENT
  buf.writeBigUInt64LE(BigInt(shdrOff), 40); // e_shoff
  buf.writeUInt16LE(64, 52); // e_ehsize
  buf.writeUInt16LE(64, 58); // e_shentsize
  buf.writeUInt16LE(sections.length, 60); // e_shnum

  dynstrBuf.copy(buf, dynstrOff);
  dynsymBuf.copy(buf, dynsymOff);
  rodataBuf.copy(buf, rodataOff);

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

function encodeUleb128(value) {
  const bytes = [];
  let v = BigInt(value);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    bytes.push(b);
  } while (v !== 0n);
  return Buffer.from(bytes);
}

/**
 * Build a minimal flat Mach-O export trie: root node -> 1 terminal leaf per symbol.
 */
function buildMachOExportTrie(rawSymbols) {
  if (rawSymbols.length === 0) {
    return Buffer.from([0, 0]);
  }
  // Each leaf: terminalSize=2, flags=0, addr=0, childCount=0 -> 4 bytes
  const leafBuf = Buffer.from([2, 0, 0, 0]);

  // Iteratively converge root node byte length so child offsets are exact
  let rootSizeEstimate = 2 + rawSymbols.reduce((a, s) => a + Buffer.byteLength(s, "utf8") + 4, 0);
  for (let pass = 0; pass < 5; pass++) {
    const parts = [Buffer.from([0, rawSymbols.length])]; // terminalSize=0, childCount=N
    let leafOff = rootSizeEstimate;
    for (const sym of rawSymbols) {
      parts.push(Buffer.from(sym, "utf8"), Buffer.from([0]), encodeUleb128(leafOff));
      leafOff += leafBuf.length;
    }
    const rootBuf = Buffer.concat(parts);
    if (rootBuf.length === rootSizeEstimate) {
      return Buffer.concat([rootBuf, ...rawSymbols.map(() => leafBuf)]);
    }
    rootSizeEstimate = rootBuf.length;
  }
  throw new Error("Failed to converge Mach-O export trie offsets");
}

/**
 * Build a minimal Thin 64-bit Mach-O buffer (LE) with LC_DYLD_EXPORTS_TRIE.
 */
function buildMachO64TrieBuffer(rawSymbols, { cputype = 0x0100000c, customTrieBuf = null } = {}) {
  const trieBuf = customTrieBuf ?? buildMachOExportTrie(rawSymbols);
  const headerSize = 32;
  const cmdSize = 16; // LC_DYLD_EXPORTS_TRIE
  const trieOff = headerSize + cmdSize;
  const buf = Buffer.alloc(trieOff + trieBuf.length);

  // mach_header_64 (LE)
  buf.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
  buf.writeUInt32LE(cputype, 4);
  buf.writeUInt32LE(6, 12); // MH_DYLIB
  buf.writeUInt32LE(1, 16); // ncmds
  buf.writeUInt32LE(cmdSize, 20); // sizeofcmds

  // LC_DYLD_EXPORTS_TRIE (0x80000033)
  buf.writeUInt32LE(0x80000033, 32);
  buf.writeUInt32LE(cmdSize, 36);
  buf.writeUInt32LE(trieOff, 40);
  buf.writeUInt32LE(trieBuf.length, 44);

  trieBuf.copy(buf, trieOff);
  return buf;
}

/**
 * Wrap multiple Thin Mach-O slices in a Universal Fat Mach-O binary (FAT_MAGIC 0xCAFEBABE).
 */
function buildUniversalFatMachOBuffer(slices) {
  const headerSize = 8 + slices.length * 20;
  const alignedStart = Math.ceil(headerSize / 16) * 16;
  const offsets = [];
  let cursor = alignedStart;
  for (const s of slices) {
    offsets.push(cursor);
    cursor += Math.ceil(s.length / 16) * 16;
  }
  const buf = Buffer.alloc(cursor);
  buf.writeUInt32BE(0xcafebabe, 0); // FAT_MAGIC
  buf.writeUInt32BE(slices.length, 4);
  for (let i = 0; i < slices.length; i++) {
    const off = 8 + i * 20;
    buf.writeUInt32BE(i === 0 ? 0x0100000c : 0x01000007, off); // arm64, x86_64
    buf.writeUInt32BE(0, off + 4); // cpusubtype
    buf.writeUInt32BE(offsets[i], off + 8);
    buf.writeUInt32BE(slices[i].length, off + 12);
    buf.writeUInt32BE(4, off + 16); // align
    slices[i].copy(buf, offsets[i]);
  }
  return buf;
}

// ---------------------------------------------------------------------------
// FFI-EXP-01 .. FFI-EXP-10
// ---------------------------------------------------------------------------

test("FFI-EXP-01: PE32+ exporting 17 prod symbols + forbidden decoy in .rdata outside export table -> PASS", () => {
  const pe = buildPe32PlusBuffer(REQUIRED_PROD_EXPORTS, {
    rdataDecoyStrings: [FORBIDDEN_TEST_EXPORTS[0], "pca_runtime_fake_decoy_string"],
  });
  // Sanity-check raw binary bytes genuinely contain the forbidden string as a decoy in .rdata
  assert.ok(pe.includes(Buffer.from(FORBIDDEN_TEST_EXPORTS[0])));

  const res = verifyExportBuffer(pe);
  assert.equal(res.ok, true, `Expected PASS, got errors: ${res.errors.join("; ")}`);
  assert.equal(res.format, "PE32+");
  assert.equal(res.sliceResults[0].pcaExports.length, 17);
});

test("FFI-EXP-02: PE32+ leaking test-ffi-harness symbol in IMAGE_EXPORT_DIRECTORY -> FAIL", () => {
  const pe = buildPe32PlusBuffer([...REQUIRED_PROD_EXPORTS, "pca_runtime_advance_virtual_clock"]);
  const res = verifyExportBuffer(pe);
  assert.equal(res.ok, false);
  assert.ok(
    res.errors.some((e) => e.includes("pca_runtime_advance_virtual_clock")),
    `Expected error naming leaked symbol, got: ${res.errors.join("; ")}`,
  );
});

test("FFI-EXP-03: ELF64 exporting 17 prod symbols + STV_HIDDEN / SHN_UNDEF / STB_LOCAL noise -> PASS", () => {
  const syms = [
    ...REQUIRED_PROD_EXPORTS.map((name) => ({ name, binding: 1, visibility: 0, shndx: 1 })),
    // Hidden symbol (STV_HIDDEN = 2) -> must NOT count as dynamic export
    { name: "pca_runtime_new_with_virtual_clock", binding: 1, visibility: 2, shndx: 1 },
    // Undefined import (SHN_UNDEF = 0) -> must NOT count as dynamic export
    { name: "pca_runtime_advance_virtual_clock", binding: 1, visibility: 0, shndx: 0 },
    // Local symbol (STB_LOCAL = 0) -> must NOT count as dynamic export
    { name: "pca_runtime_credit_settled_receive_for_test", binding: 0, visibility: 0, shndx: 1 },
  ];
  const elf = buildElf64Buffer(syms);
  const res = verifyExportBuffer(elf);
  assert.equal(res.ok, true, `Expected PASS, got errors: ${res.errors.join("; ")}`);
  assert.equal(res.format, "ELF64");
  assert.equal(res.sliceResults[0].pcaExports.length, 17);
});

test("FFI-EXP-04: ELF64 missing required export even though string exists in .rodata -> FAIL", () => {
  const missingSym = "pca_runtime_query_market_listings_json";
  const syms = REQUIRED_PROD_EXPORTS.filter((s) => s !== missingSym).map((name) => ({
    name,
    binding: 1,
    visibility: 0,
    shndx: 1,
  }));
  const elf = buildElf64Buffer(syms, { rodataStrings: [missingSym] });
  // Confirm raw buffer includes the missing symbol name in .rodata (defeating naive substring check!)
  assert.ok(elf.includes(Buffer.from(missingSym)));

  const res = verifyExportBuffer(elf);
  assert.equal(res.ok, false);
  assert.ok(
    res.errors.some((e) => e.includes(missingSym)),
    `Expected missing symbol error, got: ${res.errors.join("; ")}`,
  );
});

test("FFI-EXP-05: Mach-O 64-bit LC_DYLD_EXPORTS_TRIE with leading _ exports 17 prod symbols -> PASS", () => {
  const macho = buildMachO64TrieBuffer(REQUIRED_PROD_EXPORTS.map((s) => `_${s}`));
  const res = verifyExportBuffer(macho);
  assert.equal(res.ok, true, `Expected PASS, got errors: ${res.errors.join("; ")}`);
  assert.equal(res.format, "MACH-O-64");
  assert.equal(res.sliceResults[0].pcaExports.length, 17);
});

test("FFI-EXP-06: Universal Fat Mach-O (arm64 clean + x86_64 leaking test symbol) -> FAIL", () => {
  const arm64Slice = buildMachO64TrieBuffer(
    REQUIRED_PROD_EXPORTS.map((s) => `_${s}`),
    { cputype: 0x0100000c },
  );
  const x64LeakySlice = buildMachO64TrieBuffer(
    [...REQUIRED_PROD_EXPORTS, "pca_runtime_set_settlement_mode_for_test"].map((s) => `_${s}`),
    { cputype: 0x01000007 },
  );
  const fat = buildUniversalFatMachOBuffer([arm64Slice, x64LeakySlice]);
  const res = verifyExportBuffer(fat);
  assert.equal(res.ok, false);
  assert.equal(res.format, "MACH-O-FAT");
  assert.ok(
    res.errors.some(
      (e) => e.includes("fat-slice[1]") && e.includes("pca_runtime_set_settlement_mode_for_test"),
    ),
    `Expected fat-slice[1] leak error, got: ${res.errors.join("; ")}`,
  );
});

test("FFI-EXP-07: Undeclared pca_runtime_debug_dump_keys rejected in PE32+, ELF64, and Mach-O 64-bit -> FAIL", () => {
  const undeclared = "pca_runtime_debug_dump_keys";

  const peRes = verifyExportBuffer(buildPe32PlusBuffer([...REQUIRED_PROD_EXPORTS, undeclared]));
  assert.equal(peRes.ok, false);
  assert.ok(peRes.errors.some((e) => e.includes(undeclared)));

  const elfRes = verifyExportBuffer(
    buildElf64Buffer(
      [...REQUIRED_PROD_EXPORTS, undeclared].map((name) => ({ name, binding: 1, visibility: 0, shndx: 1 })),
    ),
  );
  assert.equal(elfRes.ok, false);
  assert.ok(elfRes.errors.some((e) => e.includes(undeclared)));

  const machoRes = verifyExportBuffer(
    buildMachO64TrieBuffer([...REQUIRED_PROD_EXPORTS, undeclared].map((s) => `_${s}`)),
  );
  assert.equal(machoRes.ok, false);
  assert.ok(machoRes.errors.some((e) => e.includes(undeclared)));
});

test("FFI-EXP-08: Truncated, empty, corrupted, and unknown-magic buffers fail closed -> FAIL", () => {
  for (const bad of [
    Buffer.alloc(0),
    Buffer.from("MZ"),
    Buffer.from("NOT_A_BINARY_HEADER_1234567890"),
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01]), // truncated ELF
    Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00]), // truncated Mach-O
  ]) {
    const res = verifyExportBuffer(bad);
    assert.equal(res.ok, false, "Malformed binary must fail closed");
    assert.ok(res.errors.length > 0);
  }
});

test("FFI-EXP-09: PE32+ structural & BSS rvaToOffset bounds fail closed (SEC-P4S6-SPEC-07/10) -> FAIL", () => {
  // (a) e_lfanew < 0x40
  const lowLfanew = buildPe32PlusBuffer(REQUIRED_PROD_EXPORTS, { eLfanew: 0x20 });
  const rA = verifyExportBuffer(lowLfanew);
  assert.equal(rA.ok, false);
  assert.ok(rA.errors[0].includes("e_lfanew"));

  // (b) exportDirSize < 40
  const smallExpDir = buildPe32PlusBuffer(REQUIRED_PROD_EXPORTS, { exportDirSizeOverride: 39 });
  const rB = verifyExportBuffer(smallExpDir);
  assert.equal(rB.ok, false);
  assert.ok(rB.errors[0].includes("exportDirSize"));

  // (c) RVA landing in zero-padded BSS beyond sizeOfRawData (virtualSize > sizeOfRawData)
  const bssPe = buildPe32PlusBuffer(REQUIRED_PROD_EXPORTS, { bssNameRva: true });
  const rC = verifyExportBuffer(bssPe);
  assert.equal(rC.ok, false);
  assert.ok(rC.errors[0].includes("BSS"));

  // (d) ordinal >= numberOfFunctions
  const badOrd = buildPe32PlusBuffer(REQUIRED_PROD_EXPORTS, { corruptOrdinal: 999 });
  const rD = verifyExportBuffer(badOrd);
  assert.equal(rD.ok, false);
  assert.ok(rD.errors[0].includes("ordinal"));

  // (e) Exported symbol name > 1024 bytes
  const longName = "pca_runtime_" + "a".repeat(1025);
  const longPe = buildPe32PlusBuffer([...REQUIRED_PROD_EXPORTS, longName]);
  const rE = verifyExportBuffer(longPe);
  assert.equal(rE.ok, false);
  assert.ok(rE.errors[0].includes("1024"));
});

test("FFI-EXP-10: Java .class 0xCAFEBABE, ELF dup dynsym/misaligned/STB_GNU_UNIQUE, Mach-O trie caps -> FAIL", () => {
  // (a) Java .class magic (0xCAFEBABE, minor=0, major=55 -> nfat_arch=55 > 16)
  const javaClass = Buffer.alloc(64);
  javaClass.writeUInt32BE(0xcafebabe, 0);
  javaClass.writeUInt16BE(0, 4); // minor_version
  javaClass.writeUInt16BE(55, 6); // major_version (Java 11 -> u32 BE = 55 > 16)
  const rJava = verifyExportBuffer(javaClass);
  assert.equal(rJava.ok, false);
  assert.ok(rJava.errors[0].includes("nfat_arch"));

  // (b1) ELF with duplicate SHT_DYNSYM
  const dupElf = buildElf64Buffer(
    REQUIRED_PROD_EXPORTS.map((name) => ({ name, binding: 1, visibility: 0, shndx: 1 })),
    { duplicateDynsym: true },
  );
  const rDup = verifyExportBuffer(dupElf);
  assert.equal(rDup.ok, false);
  assert.ok(rDup.errors[0].includes("SHT_DYNSYM"));

  // (b2) ELF with sh_size % sh_entsize !== 0
  const misalignElf = buildElf64Buffer(
    REQUIRED_PROD_EXPORTS.map((name) => ({ name, binding: 1, visibility: 0, shndx: 1 })),
    { misalignDynsymSize: true },
  );
  const rMis = verifyExportBuffer(misalignElf);
  assert.equal(rMis.ok, false);
  assert.ok(rMis.errors[0].includes("sh_entsize"));

  // (c) ELF STB_GNU_UNIQUE (binding = 10) leaked test symbol MUST be caught!
  const gnuUniqueElf = buildElf64Buffer([
    ...REQUIRED_PROD_EXPORTS.map((name) => ({ name, binding: 1, visibility: 0, shndx: 1 })),
    { name: "pca_runtime_credit_settled_receive_for_test", binding: 10, visibility: 0, shndx: 1 },
  ]);
  const rUnique = verifyExportBuffer(gnuUniqueElf);
  assert.equal(rUnique.ok, false);
  assert.ok(
    rUnique.errors.some((e) => e.includes("pca_runtime_credit_settled_receive_for_test")),
    `Expected STB_GNU_UNIQUE leak detection, got: ${rUnique.errors.join("; ")}`,
  );

  // (d1) Mach-O export trie exceeding 200_000 visited nodes (self-loop cycle: node 0 -> edge "" -> offset 0)
  const cyclicTrie = Buffer.from([0x00, 0x01, 0x00, 0x00]); // termSize=0, childCount=1, edge="", childOff=0
  const cyclicMacho = buildMachO64TrieBuffer([], { customTrieBuf: cyclicTrie });
  const rCycle = verifyExportBuffer(cyclicMacho);
  assert.equal(rCycle.ok, false);
  assert.ok(rCycle.errors[0].includes("200000"));

  // (d2) Mach-O export trie edge / accumulated symbol exceeding 1024 bytes
  const hugeEdge = Buffer.concat([
    Buffer.from([0x00, 0x01]), // termSize=0, childCount=1
    Buffer.from("_" + "x".repeat(1025), "utf8"),
    Buffer.from([0x00, 0x00]),
  ]);
  const hugeMacho = buildMachO64TrieBuffer([], { customTrieBuf: hugeEdge });
  const rHuge = verifyExportBuffer(hugeMacho);
  assert.equal(rHuge.ok, false);
  assert.ok(rHuge.errors[0].includes("1024"));

  // Sanity: parseBinaryExports throws cleanly on unknown magic
  assert.throws(() => parseBinaryExports(Buffer.from("BAD!")));
});
