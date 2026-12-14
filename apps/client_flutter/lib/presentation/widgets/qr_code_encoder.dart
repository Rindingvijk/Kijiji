/// Zero-Dependency Pure-Dart ISO/IEC 18004:2015 Model 2 QR Code Matrix Encoder
/// (`NOSTR_MARKET_LISTINGS_30402.md` §4, `ADR-0002`, `DAG-03`).
///
/// Technical profile:
/// - Versions 1 (`21×21`) through 17 (`85×85`), Error Correction Level M (~15% recovery)
/// - Automatic Alphanumeric (`0-9 A-Z $ % * + - . / :` + space) vs UTF-8 Byte mode selection
/// - Exact GF(256) Reed-Solomon error correction (primitive polynomial `0x11D`)
/// - Exact alignment patterns (`V2..V17`), 3 finder patterns + separators, timing patterns,
///   dark module `(4V + 9, 8)`, all 8 mask patterns evaluated with ISO/IEC 18004 N1–N4 penalties,
///   BCH(15,5) format string (`XOR 0x5412`), and Golay(18,6) version info (`V >= 7`)
/// - Fail-closed `null` on empty input or Version 17 capacity overflow (never throws in UI).
///
/// Strictly Tier 3 (`DAG-03`): ZERO `dart:ffi`, ZERO `lib/core/security/`, ZERO external packages.

import 'dart:convert';
import 'dart:typed_data';

/// Specification parameters for an ISO/IEC 18004 Level M QR Version (`V1..V17`).
class QrVersionSpec {
  const QrVersionSpec({
    required this.version,
    required this.totalCodewords,
    required this.dataCodewords,
    required this.ecPerBlock,
    required this.group1Blocks,
    required this.group1DataCodewords,
    required this.group2Blocks,
    required this.group2DataCodewords,
    required this.alignmentCoords,
  });

  final int version;
  final int totalCodewords;
  final int dataCodewords;
  final int ecPerBlock;
  final int group1Blocks;
  final int group1DataCodewords;
  final int group2Blocks;
  final int group2DataCodewords;
  final List<int> alignmentCoords;

  int get size => 17 + 4 * version;
  int get totalBlocks => group1Blocks + group2Blocks;
}

/// Immutable rendered QR Code boolean matrix (`size × size`).
class QrMatrix {
  const QrMatrix({
    required this.version,
    required this.size,
    required this.maskPattern,
    required this.isAlphanumericMode,
    required Uint8List modules,
  }) : _modules = modules;

  final int version;
  final int size;
  final int maskPattern;
  final bool isAlphanumericMode;
  final Uint8List _modules;

  /// Returns `true` if the module at ([row], [col]) is dark (`1`).
  bool isDark(int row, int col) {
    if (row < 0 || row >= size || col < 0 || col >= size) {
      return false;
    }
    return _modules[row * size + col] != 0;
  }
}

/// Pure-Dart ISO/IEC 18004:2015 Model 2 QR Code encoder (Versions 1–17, ECC Level M).
class QrCodeEncoder {
  const QrCodeEncoder._();

  static const String _alnumAlphabet =
      r'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

  /// ISO/IEC 18004:2015 Table 9 & Annex E specifications for Versions 1–17, ECC Level M.
  static const List<QrVersionSpec> levelMSpecs = <QrVersionSpec>[
    QrVersionSpec(
      version: 1,
      totalCodewords: 26,
      dataCodewords: 16,
      ecPerBlock: 10,
      group1Blocks: 1,
      group1DataCodewords: 16,
      group2Blocks: 0,
      group2DataCodewords: 0,
      alignmentCoords: <int>[],
    ),
    QrVersionSpec(
      version: 2,
      totalCodewords: 44,
      dataCodewords: 28,
      ecPerBlock: 16,
      group1Blocks: 1,
      group1DataCodewords: 28,
      group2Blocks: 0,
      group2DataCodewords: 0,
      alignmentCoords: <int>[6, 18],
    ),
    QrVersionSpec(
      version: 3,
      totalCodewords: 70,
      dataCodewords: 44,
      ecPerBlock: 26,
      group1Blocks: 1,
      group1DataCodewords: 44,
      group2Blocks: 0,
      group2DataCodewords: 0,
      alignmentCoords: <int>[6, 22],
    ),
    QrVersionSpec(
      version: 4,
      totalCodewords: 100,
      dataCodewords: 64,
      ecPerBlock: 18,
      group1Blocks: 2,
      group1DataCodewords: 32,
      group2Blocks: 0,
      group2DataCodewords: 0,
      alignmentCoords: <int>[6, 26],
    ),
    QrVersionSpec(
      version: 5,
      totalCodewords: 134,
      dataCodewords: 86,
      ecPerBlock: 24,
      group1Blocks: 2,
      group1DataCodewords: 43,
      group2Blocks: 0,
      group2DataCodewords: 0,
      alignmentCoords: <int>[6, 30],
    ),
    QrVersionSpec(
      version: 6,
      totalCodewords: 172,
      dataCodewords: 108,
      ecPerBlock: 16,
      group1Blocks: 4,
      group1DataCodewords: 27,
      group2Blocks: 0,
      group2DataCodewords: 0,
      alignmentCoords: <int>[6, 34],
    ),
    QrVersionSpec(
      version: 7,
      totalCodewords: 196,
      dataCodewords: 124,
      ecPerBlock: 18,
      group1Blocks: 4,
      group1DataCodewords: 31,
      group2Blocks: 0,
      group2DataCodewords: 0,
      alignmentCoords: <int>[6, 22, 38],
    ),
    QrVersionSpec(
      version: 8,
      totalCodewords: 242,
      dataCodewords: 154,
      ecPerBlock: 22,
      group1Blocks: 2,
      group1DataCodewords: 38,
      group2Blocks: 2,
      group2DataCodewords: 39,
      alignmentCoords: <int>[6, 24, 42],
    ),
    QrVersionSpec(
      version: 9,
      totalCodewords: 292,
      dataCodewords: 182,
      ecPerBlock: 22,
      group1Blocks: 3,
      group1DataCodewords: 36,
      group2Blocks: 2,
      group2DataCodewords: 37,
      alignmentCoords: <int>[6, 26, 46],
    ),
    QrVersionSpec(
      version: 10,
      totalCodewords: 346,
      dataCodewords: 216,
      ecPerBlock: 26,
      group1Blocks: 4,
      group1DataCodewords: 43,
      group2Blocks: 1,
      group2DataCodewords: 44,
      alignmentCoords: <int>[6, 28, 50],
    ),
    QrVersionSpec(
      version: 11,
      totalCodewords: 404,
      dataCodewords: 254,
      ecPerBlock: 30,
      group1Blocks: 1,
      group1DataCodewords: 50,
      group2Blocks: 4,
      group2DataCodewords: 51,
      alignmentCoords: <int>[6, 30, 54],
    ),
    QrVersionSpec(
      version: 12,
      totalCodewords: 466,
      dataCodewords: 290,
      ecPerBlock: 22,
      group1Blocks: 6,
      group1DataCodewords: 36,
      group2Blocks: 2,
      group2DataCodewords: 37,
      alignmentCoords: <int>[6, 32, 58],
    ),
    QrVersionSpec(
      version: 13,
      totalCodewords: 532,
      dataCodewords: 334,
      ecPerBlock: 22,
      group1Blocks: 8,
      group1DataCodewords: 37,
      group2Blocks: 1,
      group2DataCodewords: 38,
      alignmentCoords: <int>[6, 34, 62],
    ),
    QrVersionSpec(
      version: 14,
      totalCodewords: 581,
      dataCodewords: 365,
      ecPerBlock: 24,
      group1Blocks: 4,
      group1DataCodewords: 40,
      group2Blocks: 5,
      group2DataCodewords: 41,
      alignmentCoords: <int>[6, 26, 46, 66],
    ),
    QrVersionSpec(
      version: 15,
      totalCodewords: 655,
      dataCodewords: 415,
      ecPerBlock: 24,
      group1Blocks: 5,
      group1DataCodewords: 41,
      group2Blocks: 5,
      group2DataCodewords: 42,
      alignmentCoords: <int>[6, 26, 48, 70],
    ),
    QrVersionSpec(
      version: 16,
      totalCodewords: 733,
      dataCodewords: 453,
      ecPerBlock: 28,
      group1Blocks: 7,
      group1DataCodewords: 45,
      group2Blocks: 3,
      group2DataCodewords: 46,
      alignmentCoords: <int>[6, 26, 50, 74],
    ),
    QrVersionSpec(
      version: 17,
      totalCodewords: 815,
      dataCodewords: 507,
      ecPerBlock: 28,
      group1Blocks: 10,
      group1DataCodewords: 46,
      group2Blocks: 1,
      group2DataCodewords: 47,
      alignmentCoords: <int>[6, 30, 54, 78],
    ),
  ];

  // GF(256) tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
  static final Uint8List _gfExp = _buildGfExpTable();
  static final Uint8List _gfLog = _buildGfLogTable(_gfExp);

  static Uint8List _buildGfExpTable() {
    final Uint8List exp = Uint8List(512);
    int x = 1;
    for (int i = 0; i < 255; i++) {
      exp[i] = x;
      x <<= 1;
      if ((x & 0x100) != 0) {
        x ^= 0x11D;
      }
    }
    for (int i = 255; i < 512; i++) {
      exp[i] = exp[i - 255];
    }
    return exp;
  }

  static Uint8List _buildGfLogTable(Uint8List exp) {
    final Uint8List log = Uint8List(256);
    for (int i = 0; i < 255; i++) {
      log[exp[i]] = i;
    }
    return log;
  }

  /// GF(256) multiplication with primitive polynomial `0x11D`.
  static int gfMul(int a, int b) {
    if (a == 0 || b == 0) return 0;
    return _gfExp[_gfLog[a] + _gfLog[b]];
  }

  /// Evaluates GF(256) Reed-Solomon syndromes `S_i = codeword(alpha^i)` for `i = 0..ecLen-1`.
  /// Every element MUST be `0` for a valid ISO/IEC 18004 RS block.
  static List<int> computeRsSyndromes(List<int> blockCodewords, int ecLen) {
    final List<int> syndromes = List<int>.filled(ecLen, 0);
    for (int i = 0; i < ecLen; i++) {
      final int root = _gfExp[i];
      int acc = 0;
      for (final int cw in blockCodewords) {
        acc = gfMul(acc, root) ^ (cw & 0xFF);
      }
      syndromes[i] = acc;
    }
    return syndromes;
  }

  /// Computes BCH(15,5) format bits for ECC Level M (`00`) and [maskPattern] (`0..7`),
  /// XORed with ISO/IEC 18004 format mask `0x5412`.
  static int computeFormatBitsLevelM(int maskPattern) {
    final int data5 = maskPattern & 0x7; // Level M = 0b00 << 3 | mask
    int rem = data5 << 10;
    for (int i = 14; i >= 10; i--) {
      if (((rem >> i) & 1) != 0) {
        rem ^= 0x537 << (i - 10);
      }
    }
    return ((data5 << 10) | rem) ^ 0x5412;
  }

  /// Computes Golay(18,6) version information bits for `version >= 7` (ISO/IEC 18004 Annex D).
  static int computeVersionBits(int version) {
    int rem = version << 12;
    for (int i = 17; i >= 12; i--) {
      if (((rem >> i) & 1) != 0) {
        rem ^= 0x1F25 << (i - 12);
      }
    }
    return (version << 12) | rem;
  }

  /// Returns `true` iff every character of [text] belongs to the ISO/IEC 18004 Alphanumeric charset.
  static bool canUseAlphanumericMode(String text) {
    if (text.isEmpty) return false;
    for (int i = 0; i < text.length; i++) {
      if (_alnumAlphabet.indexOf(text[i]) < 0) {
        return false;
      }
    }
    return true;
  }

  /// Encodes [data] into an ISO/IEC 18004 Level M [QrMatrix] (Versions 1–17).
  ///
  /// Returns `null` fail-closed if [data] is empty or exceeds Version 17 capacity.
  static QrMatrix? tryEncode(String data) {
    if (data.isEmpty) {
      return null;
    }

    final bool useAlnum = canUseAlphanumericMode(data);
    final List<int>? utf8Bytes = useAlnum ? null : utf8.encode(data);
    final int payloadBits = useAlnum
        ? (data.length ~/ 2) * 11 + (data.length.isOdd ? 6 : 0)
        : utf8Bytes!.length * 8;

    QrVersionSpec? chosenSpec;
    for (final QrVersionSpec spec in levelMSpecs) {
      final int countBits = useAlnum
          ? (spec.version <= 9 ? 9 : 11)
          : (spec.version <= 9 ? 8 : 16);
      final int totalRequiredBits = 4 + countBits + payloadBits;
      if (totalRequiredBits <= spec.dataCodewords * 8) {
        chosenSpec = spec;
        break;
      }
    }
    if (chosenSpec == null) {
      return null;
    }

    final Uint8List dataCodewords = _buildDataCodewords(
      spec: chosenSpec,
      useAlnum: useAlnum,
      text: data,
      utf8Bytes: utf8Bytes,
    );
    final Uint8List interleaved = _encodeAndInterleaveBlocks(
      spec: chosenSpec,
      dataCodewords: dataCodewords,
    );

    final int size = chosenSpec.size;
    final Uint8List baseModules = Uint8List(size * size);
    final Uint8List isFunction = Uint8List(size * size);

    _drawFunctionPatterns(chosenSpec, baseModules, isFunction);
    _placeDataBits(size, interleaved, baseModules, isFunction);

    int bestMask = 0;
    int bestPenalty = 0x7FFFFFFF;
    Uint8List? bestModules;

    for (int mask = 0; mask < 8; mask++) {
      final Uint8List candidate = Uint8List.fromList(baseModules);
      _applyMask(size, mask, candidate, isFunction);
      _drawFormatBits(size, computeFormatBitsLevelM(mask), candidate);
      if (chosenSpec.version >= 7) {
        _drawVersionBits(
          size,
          computeVersionBits(chosenSpec.version),
          candidate,
        );
      }
      final int penalty = _evaluatePenalty(size, candidate);
      if (penalty < bestPenalty) {
        bestPenalty = penalty;
        bestMask = mask;
        bestModules = candidate;
      }
    }

    return QrMatrix(
      version: chosenSpec.version,
      size: size,
      maskPattern: bestMask,
      isAlphanumericMode: useAlnum,
      modules: bestModules!,
    );
  }

  static Uint8List _buildDataCodewords({
    required QrVersionSpec spec,
    required bool useAlnum,
    required String text,
    required List<int>? utf8Bytes,
  }) {
    final List<int> bits = <int>[];
    void appendBits(int value, int bitCount) {
      for (int i = bitCount - 1; i >= 0; i--) {
        bits.add((value >> i) & 1);
      }
    }

    if (useAlnum) {
      appendBits(0x2, 4); // Alphanumeric mode indicator
      appendBits(text.length, spec.version <= 9 ? 9 : 11);
      int i = 0;
      while (i + 1 < text.length) {
        final int v1 = _alnumAlphabet.indexOf(text[i]);
        final int v2 = _alnumAlphabet.indexOf(text[i + 1]);
        appendBits(v1 * 45 + v2, 11);
        i += 2;
      }
      if (i < text.length) {
        appendBits(_alnumAlphabet.indexOf(text[i]), 6);
      }
    } else {
      final List<int> bytes = utf8Bytes!;
      appendBits(0x4, 4); // Byte mode indicator
      appendBits(bytes.length, spec.version <= 9 ? 8 : 16);
      for (final int b in bytes) {
        appendBits(b, 8);
      }
    }

    final int capacityBits = spec.dataCodewords * 8;
    final int terminatorLen =
        (capacityBits - bits.length).clamp(0, 4);
    for (int i = 0; i < terminatorLen; i++) {
      bits.add(0);
    }
    while (bits.length % 8 != 0) {
      bits.add(0);
    }

    final Uint8List out = Uint8List(spec.dataCodewords);
    final int byteCount = bits.length ~/ 8;
    for (int b = 0; b < byteCount; b++) {
      int val = 0;
      for (int k = 0; k < 8; k++) {
        val = (val << 1) | bits[b * 8 + k];
      }
      out[b] = val;
    }

    int padIdx = 0;
    for (int b = byteCount; b < spec.dataCodewords; b++) {
      out[b] = padIdx.isEven ? 0xEC : 0x11;
      padIdx++;
    }
    return out;
  }

  static List<int> _rsGeneratorPoly(int degree) {
    List<int> poly = <int>[1];
    for (int i = 0; i < degree; i++) {
      final int root = _gfExp[i];
      final List<int> next = List<int>.filled(poly.length + 1, 0);
      for (int j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], root);
      }
      poly = next;
    }
    return poly;
  }

  static Uint8List _rsComputeRemainder(List<int> data, int ecLen) {
    final List<int> gen = _rsGeneratorPoly(ecLen);
    final Uint8List rem = Uint8List(ecLen);
    for (final int b in data) {
      final int factor = (b & 0xFF) ^ rem[0];
      for (int j = 0; j < ecLen - 1; j++) {
        rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
      }
      rem[ecLen - 1] = gfMul(gen[ecLen], factor);
    }
    return rem;
  }

  static Uint8List _encodeAndInterleaveBlocks({
    required QrVersionSpec spec,
    required Uint8List dataCodewords,
  }) {
    final List<Uint8List> dataBlocks = <Uint8List>[];
    final List<Uint8List> ecBlocks = <Uint8List>[];
    int offset = 0;

    for (int i = 0; i < spec.group1Blocks; i++) {
      final Uint8List blk = Uint8List.sublistView(
        dataCodewords,
        offset,
        offset + spec.group1DataCodewords,
      );
      offset += spec.group1DataCodewords;
      dataBlocks.add(blk);
      ecBlocks.add(_rsComputeRemainder(blk, spec.ecPerBlock));
    }
    for (int i = 0; i < spec.group2Blocks; i++) {
      final Uint8List blk = Uint8List.sublistView(
        dataCodewords,
        offset,
        offset + spec.group2DataCodewords,
      );
      offset += spec.group2DataCodewords;
      dataBlocks.add(blk);
      ecBlocks.add(_rsComputeRemainder(blk, spec.ecPerBlock));
    }

    final Uint8List result = Uint8List(spec.totalCodewords);
    int outIdx = 0;
    final int maxDataLen = spec.group2Blocks > 0
        ? spec.group2DataCodewords
        : spec.group1DataCodewords;
    for (int col = 0; col < maxDataLen; col++) {
      for (final Uint8List blk in dataBlocks) {
        if (col < blk.length) {
          result[outIdx++] = blk[col];
        }
      }
    }
    for (int col = 0; col < spec.ecPerBlock; col++) {
      for (final Uint8List ec in ecBlocks) {
        result[outIdx++] = ec[col];
      }
    }
    return result;
  }

  static void _setFunctionModule(
    int size,
    int row,
    int col,
    bool dark,
    Uint8List modules,
    Uint8List isFunction,
  ) {
    if (row < 0 || row >= size || col < 0 || col >= size) return;
    final int idx = row * size + col;
    modules[idx] = dark ? 1 : 0;
    isFunction[idx] = 1;
  }

  static void _drawFinderPattern(
    int size,
    int topRow,
    int leftCol,
    Uint8List modules,
    Uint8List isFunction,
  ) {
    for (int dy = -1; dy <= 7; dy++) {
      for (int dx = -1; dx <= 7; dx++) {
        final int r = topRow + dy;
        final int c = leftCol + dx;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        final bool inBorder = dy == 0 || dy == 6 || dx == 0 || dx == 6;
        final bool inCenter = dy >= 2 && dy <= 4 && dx >= 2 && dx <= 4;
        final bool inSeparator = dy == -1 || dy == 7 || dx == -1 || dx == 7;
        final bool dark = !inSeparator && (inBorder || inCenter);
        _setFunctionModule(size, r, c, dark, modules, isFunction);
      }
    }
  }

  static void _drawAlignmentPattern(
    int size,
    int centerRow,
    int centerCol,
    Uint8List modules,
    Uint8List isFunction,
  ) {
    for (int dy = -2; dy <= 2; dy++) {
      for (int dx = -2; dx <= 2; dx++) {
        final int dist = dy.abs() > dx.abs() ? dy.abs() : dx.abs();
        final bool dark = dist != 1;
        _setFunctionModule(
          size,
          centerRow + dy,
          centerCol + dx,
          dark,
          modules,
          isFunction,
        );
      }
    }
  }

  static void _drawFunctionPatterns(
    QrVersionSpec spec,
    Uint8List modules,
    Uint8List isFunction,
  ) {
    final int size = spec.size;

    // 1. Timing patterns (row 6 and col 6)
    for (int i = 0; i < size; i++) {
      final bool dark = i.isEven;
      _setFunctionModule(size, 6, i, dark, modules, isFunction);
      _setFunctionModule(size, i, 6, dark, modules, isFunction);
    }

    // 2. Three 7×7 finder patterns + 1-module white separators
    _drawFinderPattern(size, 0, 0, modules, isFunction);
    _drawFinderPattern(size, 0, size - 7, modules, isFunction);
    _drawFinderPattern(size, size - 7, 0, modules, isFunction);

    // 3. Alignment patterns (V2..V17), skipping corners overlapping finder patterns
    final List<int> coords = spec.alignmentCoords;
    for (final int r in coords) {
      for (final int c in coords) {
        final bool overlapsTopLeft = r <= 8 && c <= 8;
        final bool overlapsTopRight = r <= 8 && c >= size - 9;
        final bool overlapsBottomLeft = r >= size - 9 && c <= 8;
        if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) {
          continue;
        }
        _drawAlignmentPattern(size, r, c, modules, isFunction);
      }
    }

    // 4. Reserve format information areas (actual bits written after masking)
    for (int i = 0; i <= 8; i++) {
      if (i != 6) {
        _setFunctionModule(size, 8, i, false, modules, isFunction);
        _setFunctionModule(size, i, 8, false, modules, isFunction);
      }
    }
    for (int i = size - 8; i < size; i++) {
      _setFunctionModule(size, 8, i, false, modules, isFunction);
    }
    for (int i = size - 7; i < size; i++) {
      _setFunctionModule(size, i, 8, false, modules, isFunction);
    }

    // 5. Mandatory dark module at (4V + 9, 8)
    _setFunctionModule(size, 4 * spec.version + 9, 8, true, modules, isFunction);

    // 6. Reserve version information areas for V >= 7
    if (spec.version >= 7) {
      for (int a = 0; a < 6; a++) {
        for (int b = 0; b < 3; b++) {
          _setFunctionModule(size, a, size - 11 + b, false, modules, isFunction);
          _setFunctionModule(size, size - 11 + b, a, false, modules, isFunction);
        }
      }
    }
  }

  static void _placeDataBits(
    int size,
    Uint8List codewords,
    Uint8List modules,
    Uint8List isFunction,
  ) {
    final int totalBits = codewords.length * 8;
    int bitIndex = 0;
    bool upward = true;

    for (int right = size - 1; right >= 1; right -= 2) {
      if (right == 6) {
        right = 5;
      }
      for (int step = 0; step < size; step++) {
        final int row = upward ? (size - 1 - step) : step;
        for (int dx = 0; dx < 2; dx++) {
          final int col = right - dx;
          final int idx = row * size + col;
          if (isFunction[idx] != 0) continue;
          int bit = 0;
          if (bitIndex < totalBits) {
            final int byteVal = codewords[bitIndex >> 3];
            bit = (byteVal >> (7 - (bitIndex & 7))) & 1;
            bitIndex++;
          }
          modules[idx] = bit;
        }
      }
      upward = !upward;
    }
  }

  static bool _maskCondition(int mask, int r, int c) {
    switch (mask) {
      case 0:
        return (r + c) % 2 == 0;
      case 1:
        return r % 2 == 0;
      case 2:
        return c % 3 == 0;
      case 3:
        return (r + c) % 3 == 0;
      case 4:
        return ((r ~/ 2) + (c ~/ 3)) % 2 == 0;
      case 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0;
      case 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0;
      case 7:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0;
      default:
        return false;
    }
  }

  static void _applyMask(
    int size,
    int mask,
    Uint8List modules,
    Uint8List isFunction,
  ) {
    for (int r = 0; r < size; r++) {
      for (int c = 0; c < size; c++) {
        final int idx = r * size + c;
        if (isFunction[idx] == 0 && _maskCondition(mask, r, c)) {
          modules[idx] ^= 1;
        }
      }
    }
  }

  static void _drawFormatBits(int size, int formatBits, Uint8List modules) {
    // Copy 1 (around top-left finder) + Copy 2 (bottom-left col 8 & top-right row 8)
    for (int i = 0; i < 15; i++) {
      // Bit 14 = MSB, Bit 0 = LSB
      final int bit = (formatBits >> (14 - i)) & 1;

      // Copy 1
      if (i < 6) {
        modules[8 * size + i] = bit;
      } else if (i == 6) {
        modules[8 * size + 7] = bit;
      } else if (i == 7) {
        modules[8 * size + 8] = bit;
      } else if (i == 8) {
        modules[7 * size + 8] = bit;
      } else {
        modules[(14 - i) * size + 8] = bit;
      }

      // Copy 2
      if (i < 7) {
        modules[(size - 1 - i) * size + 8] = bit;
      } else {
        modules[8 * size + (size - 15 + i)] = bit;
      }
    }
  }

  static void _drawVersionBits(int size, int versionBits, Uint8List modules) {
    for (int i = 0; i < 18; i++) {
      final int bit = (versionBits >> i) & 1;
      final int a = i ~/ 3;
      final int b = i % 3;
      modules[(size - 11 + b) * size + a] = bit;
      modules[a * size + (size - 11 + b)] = bit;
    }
  }

  /// Evaluates ISO/IEC 18004:2015 Table 11 penalty score (N1 + N2 + N3 + N4).
  static int _evaluatePenalty(int size, Uint8List modules) {
    int penalty = 0;

    // N1: Adjacent modules in row/column in same color (>= 5 -> 3 + (run - 5))
    for (int r = 0; r < size; r++) {
      int runColor = modules[r * size];
      int runLen = 1;
      for (int c = 1; c < size; c++) {
        final int color = modules[r * size + c];
        if (color == runColor) {
          runLen++;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = color;
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }

    for (int c = 0; c < size; c++) {
      int runColor = modules[c];
      int runLen = 1;
      for (int r = 1; r < size; r++) {
        final int color = modules[r * size + c];
        if (color == runColor) {
          runLen++;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = color;
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }

    // N2: 2×2 blocks of same color (+3 each)
    for (int r = 0; r < size - 1; r++) {
      for (int c = 0; c < size - 1; c++) {
        final int v = modules[r * size + c];
        if (v == modules[r * size + c + 1] &&
            v == modules[(r + 1) * size + c] &&
            v == modules[(r + 1) * size + c + 1]) {
          penalty += 3;
        }
      }
    }

    // N3: 1:1:3:1:1 finder-like patterns with 4 light modules on either side (+40 each)
    bool matchesPatternAt(int Function(int k) getAt) {
      final bool p1 = getAt(0) == 1 &&
          getAt(1) == 0 &&
          getAt(2) == 1 &&
          getAt(3) == 1 &&
          getAt(4) == 1 &&
          getAt(5) == 0 &&
          getAt(6) == 1 &&
          getAt(7) == 0 &&
          getAt(8) == 0 &&
          getAt(9) == 0 &&
          getAt(10) == 0;
      if (p1) return true;
      return getAt(0) == 0 &&
          getAt(1) == 0 &&
          getAt(2) == 0 &&
          getAt(3) == 0 &&
          getAt(4) == 1 &&
          getAt(5) == 0 &&
          getAt(6) == 1 &&
          getAt(7) == 1 &&
          getAt(8) == 1 &&
          getAt(9) == 0 &&
          getAt(10) == 1;
    }

    for (int r = 0; r < size; r++) {
      final int rowBase = r * size;
      for (int c = 0; c <= size - 11; c++) {
        if (matchesPatternAt((int k) => modules[rowBase + c + k])) {
          penalty += 40;
        }
      }
    }
    for (int c = 0; c < size; c++) {
      for (int r = 0; r <= size - 11; r++) {
        if (matchesPatternAt((int k) => modules[(r + k) * size + c])) {
          penalty += 40;
        }
      }
    }

    // N4: Balance of dark modules around 50% (+10 per 5% deviation step)
    int darkCount = 0;
    final int total = size * size;
    for (int i = 0; i < total; i++) {
      darkCount += modules[i];
    }
    final int k = ((darkCount * 20 - total * 10).abs()) ~/ total;
    penalty += k * 10;

    return penalty;
  }

  /// Independent verification helper: extracts unmasked interleaved codewords directly
  /// from a rendered [QrMatrix], de-interleaves every RS block, and returns `true` iff
  /// EVERY block's GF(256) Reed-Solomon syndromes are strictly all zero!
  static bool verifyMatrixReedSolomonSyndromes(QrMatrix matrix) {
    if (matrix.version < 1 || matrix.version > levelMSpecs.length) {
      return false;
    }
    final QrVersionSpec spec = levelMSpecs[matrix.version - 1];
    final int size = spec.size;
    if (matrix.size != size) {
      return false;
    }

    final Uint8List dummyModules = Uint8List(size * size);
    final Uint8List isFunction = Uint8List(size * size);
    _drawFunctionPatterns(spec, dummyModules, isFunction);

    final Uint8List rawCodewords = Uint8List(spec.totalCodewords);
    final int totalBits = spec.totalCodewords * 8;
    int bitIndex = 0;
    bool upward = true;

    for (int right = size - 1; right >= 1; right -= 2) {
      if (right == 6) right = 5;
      for (int step = 0; step < size; step++) {
        final int row = upward ? (size - 1 - step) : step;
        for (int dx = 0; dx < 2; dx++) {
          final int col = right - dx;
          final int idx = row * size + col;
          if (isFunction[idx] != 0) continue;
          if (bitIndex >= totalBits) break;
          int bit = matrix.isDark(row, col) ? 1 : 0;
          if (_maskCondition(matrix.maskPattern, row, col)) {
            bit ^= 1;
          }
          if (bit != 0) {
            rawCodewords[bitIndex >> 3] |= 1 << (7 - (bitIndex & 7));
          }
          bitIndex++;
        }
      }
      upward = !upward;
    }

    // De-interleave data and EC codewords for every RS block
    final List<List<int>> blocks = <List<int>>[];
    for (int i = 0; i < spec.group1Blocks; i++) {
      blocks.add(List<int>.filled(spec.group1DataCodewords + spec.ecPerBlock, 0));
    }
    for (int i = 0; i < spec.group2Blocks; i++) {
      blocks.add(List<int>.filled(spec.group2DataCodewords + spec.ecPerBlock, 0));
    }

    int inIdx = 0;
    final int maxDataLen = spec.group2Blocks > 0
        ? spec.group2DataCodewords
        : spec.group1DataCodewords;
    for (int col = 0; col < maxDataLen; col++) {
      for (int b = 0; b < blocks.length; b++) {
        final int dataLen = b < spec.group1Blocks
            ? spec.group1DataCodewords
            : spec.group2DataCodewords;
        if (col < dataLen) {
          blocks[b][col] = rawCodewords[inIdx++];
        }
      }
    }
    for (int col = 0; col < spec.ecPerBlock; col++) {
      for (int b = 0; b < blocks.length; b++) {
        final int dataLen = b < spec.group1Blocks
            ? spec.group1DataCodewords
            : spec.group2DataCodewords;
        blocks[b][dataLen + col] = rawCodewords[inIdx++];
      }
    }

    for (final List<int> blk in blocks) {
      final List<int> syndromes = computeRsSyndromes(blk, spec.ecPerBlock);
      for (final int s in syndromes) {
        if (s != 0) return false;
      }
    }
    return true;
  }
}
