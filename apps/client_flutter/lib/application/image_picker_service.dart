/// Tier-2 Zero-Dependency Cross-Platform Image Picker & Pure-Dart EXIF/Metadata Stripper.
///
/// Security & Privacy invariants:
/// - Strict 2 MiB size ceiling (`maxProfileImageBytes = 2 * 1024 * 1024`).
/// - Fail-closed magic-byte allowlist: ONLY JPEG (`FF D8`), PNG (`89 50 4E 47 0D 0A 1A 0A`),
///   and WebP (`RIFF....WEBP`). Rejects SVG, HTML, GIF, PDF, scripts, and unknown formats.
/// - Client-side strict rendering-allowlist metadata stripping (parity with Tier-1
///   `crates/adapter-blossom-security`) before any UI preview or upload:
///   - JPEG: retains ONLY safe `APP0` (`JFIF\0`), `APP2` (`ICC_PROFILE\0`), `APP14` (`Adobe`),
///     and standard ITU-T T.81 coding segments (`SOF*`, `DHT`, `DQT`, `DRI`, `DAC`, `DNL`,
///     `SOS`, `RST0..RST7`, `EOI`); strips all other `APP*`/`COM` and post-`EOI` trailing bytes;
///     rejects invalid `0x00` markers outside SOS and zero-scan JPEGs fail-closed.
///   - PNG: retains ONLY rendering chunks (`IHDR`, `PLTE`, `IDAT`, `IEND`, `tRNS`, `gAMA`,
///     `cHRM`, `sRGB`, `iCCP`, `bKGD`, `pHYs`); enforces `IHDR == 13`, `IEND == 0`, and
///     at least one `IDAT`; strips all other chunks and post-`IEND` trailing bytes.
///   - WebP: retains ONLY RFC 9649 rendering chunks (`VP8 `, `VP8L`, `VP8X`, `ALPH`, `ANIM`,
///     `ANMF`, `ICCP`); enforces `VP8X == 10` with EXIF/XMP flags cleared and at least one
///     actual frame chunk (`VP8 `, `VP8L`, `ANMF`); strips all other chunks and post-RIFF bytes.

import 'dart:typed_data';

import 'image_picker_stub.dart'
    if (dart.library.js_interop) 'image_picker_web.dart'
    if (dart.library.io) 'image_picker_io.dart' as platform_picker;

/// Maximum accepted image size (2 MiB).
const int maxProfileImageBytes = 2 * 1024 * 1024;

/// Signature for deterministic offline test picker overrides.
typedef RawImageBytesPicker = Future<Uint8List?> Function();

/// Clean, validated, metadata-stripped image bytes ready for volatile RAM display.
class PickedProfileImage {
  const PickedProfileImage({
    required this.bytes,
    required this.mimeType,
    this.metadataStripped = true,
  });

  final Uint8List bytes;
  final String mimeType;
  final bool metadataStripped;
}

/// Fail-closed validation error thrown by [sanitizePickedImageBytes].
class ImageValidationException extends FormatException {
  const ImageValidationException(this.errorCode, super.message);

  final String errorCode;
}

/// Cross-platform profile/cover photo picker with deterministic offline test hook.
class ProfileImagePicker {
  const ProfileImagePicker._();

  /// Optional test hook returning raw image bytes (or `null` for cancel).
  /// Returned bytes are ALWAYS validated and EXIF-stripped via [sanitizePickedImageBytes].
  static RawImageBytesPicker? testPickerOverride;

  /// Picks a photo from the device (or [testPickerOverride]) and strips EXIF/metadata.
  /// Returns `null` if the user cancels. Throws [ImageValidationException] if invalid.
  static Future<PickedProfileImage?> pickImage() async {
    final bool fromDevice = testPickerOverride == null;
    final Uint8List? rawBytes = fromDevice
        ? await platform_picker.pickRawImageBytesFromDevice()
        : await testPickerOverride!();
    if (rawBytes == null) {
      return null;
    }
    try {
      return sanitizePickedImageBytes(rawBytes);
    } finally {
      if (fromDevice && rawBytes.isNotEmpty) {
        try {
          rawBytes.fillRange(0, rawBytes.length, 0);
        } on UnsupportedError {
          // Ignore unmodifiable platform views defensively.
        }
      }
    }
  }
}

/// Convenience top-level picker entrypoint delegating to [ProfileImagePicker.pickImage].
Future<PickedProfileImage?> pickImageFromDevice() =>
    ProfileImagePicker.pickImage();

/// Validates magic bytes + size ceiling (<= 2 MiB) and strips EXIF/IPTC/XMP/comment metadata.
///
/// Fails closed with [ImageValidationException] for empty, oversized, malformed,
/// or disallowed formats (SVG, HTML, GIF, PDF, text, unknown binary).
PickedProfileImage sanitizePickedImageBytes(Uint8List rawBytes) {
  if (rawBytes.isEmpty) {
    throw const ImageValidationException(
      'IMAGE_EMPTY',
      'That photo file is empty. Please choose a different image.',
    );
  }
  if (rawBytes.length > maxProfileImageBytes) {
    throw const ImageValidationException(
      'IMAGE_TOO_LARGE',
      'Photo is too large. Please choose a JPEG, PNG, or WebP image under 2 MB.',
    );
  }

  if (_isJpeg(rawBytes)) {
    final Uint8List stripped = _stripJpegMetadata(rawBytes);
    return PickedProfileImage(
      bytes: stripped,
      mimeType: 'image/jpeg',
      metadataStripped: true,
    );
  }

  if (_isPng(rawBytes)) {
    final Uint8List stripped = _stripPngMetadata(rawBytes);
    return PickedProfileImage(
      bytes: stripped,
      mimeType: 'image/png',
      metadataStripped: true,
    );
  }

  if (_isWebp(rawBytes)) {
    final Uint8List stripped = _stripWebpMetadata(rawBytes);
    return PickedProfileImage(
      bytes: stripped,
      mimeType: 'image/webp',
      metadataStripped: true,
    );
  }

  throw const ImageValidationException(
    'IMAGE_FORMAT_UNSUPPORTED',
    'Only JPEG, PNG, and WebP photos are supported.',
  );
}

/// Non-throwing wrapper returning `null` if [rawBytes] fails validation.
PickedProfileImage? trySanitizePickedImageBytes(Uint8List rawBytes) {
  try {
    return sanitizePickedImageBytes(rawBytes);
  } on FormatException {
    return null;
  }
}

bool _isJpeg(Uint8List b) =>
    b.length >= 4 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF;

bool _isPng(Uint8List b) =>
    b.length >= 8 &&
    b[0] == 0x89 &&
    b[1] == 0x50 &&
    b[2] == 0x4E &&
    b[3] == 0x47 &&
    b[4] == 0x0D &&
    b[5] == 0x0A &&
    b[6] == 0x1A &&
    b[7] == 0x0A;

bool _isWebp(Uint8List b) =>
    b.length >= 12 &&
    b[0] == 0x52 && // R
    b[1] == 0x49 && // I
    b[2] == 0x46 && // F
    b[3] == 0x46 && // F
    b[8] == 0x57 && // W
    b[9] == 0x45 && // E
    b[10] == 0x42 && // B
    b[11] == 0x50; // P

const List<int> _jpegJfifPrefix = <int>[0x4A, 0x46, 0x49, 0x46, 0x00];
const List<int> _jpegIccPrefix = <int>[
  0x49, 0x43, 0x43, 0x5F, 0x50, 0x52, 0x4F, 0x46, 0x49, 0x4C, 0x45, 0x00,
];
const List<int> _jpegAdobePrefix = <int>[0x41, 0x64, 0x6F, 0x62, 0x65];

bool _startsWithBytes(Uint8List data, List<int> prefix) {
  if (data.length < prefix.length) return false;
  for (int i = 0; i < prefix.length; i++) {
    if (data[i] != prefix[i]) return false;
  }
  return true;
}

/// Strict ITU-T T.81 JPEG rendering allowlist matching Tier-1 `crates/adapter-blossom-security`.
/// Retains ONLY safe `APP0 (JFIF\0)`, `APP2 (ICC_PROFILE\0)`, `APP14 (Adobe)`, and
/// standard coding markers (`SOF*`, `DHT`, `DAC`, `DQT`, `DNL`, `DRI`).
bool _isAllowedJpegSegment(int marker, Uint8List payload) {
  if (marker == 0xE0) {
    return _startsWithBytes(payload, _jpegJfifPrefix);
  }
  if (marker == 0xE2) {
    return _startsWithBytes(payload, _jpegIccPrefix);
  }
  if (marker == 0xEE) {
    return _startsWithBytes(payload, _jpegAdobePrefix);
  }
  // SOF0..SOF3 (0xC0..0xC3), DHT (0xC4), SOF5..SOF7 (0xC5..0xC7),
  // SOF9..SOF11 (0xC9..0xCB), DAC (0xCC), SOF13..SOF15 (0xCD..0xCF)
  if (marker >= 0xC0 && marker <= 0xCF && marker != 0xC8) {
    return true;
  }
  // DQT (0xDB), DNL (0xDC), DRI (0xDD)
  if (marker == 0xDB || marker == 0xDC || marker == 0xDD) {
    return true;
  }
  return false;
}

Uint8List _stripJpegMetadata(Uint8List raw) {
  final BytesBuilder out = BytesBuilder(copy: true);
  out.addByte(0xFF);
  out.addByte(0xD8);

  int offset = 2;
  bool sawSos = false;
  bool sawEoi = false;

  while (offset < raw.length) {
    if (raw[offset] != 0xFF) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'Could not read this JPEG photo safely.',
      );
    }
    while (offset < raw.length && raw[offset] == 0xFF) {
      offset++;
    }
    if (offset >= raw.length) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This JPEG photo appears incomplete.',
      );
    }

    final int marker = raw[offset++];

    // EOI (End of Image): finalize and drop any trailing appended bytes
    if (marker == 0xD9) {
      out.addByte(0xFF);
      out.addByte(0xD9);
      sawEoi = true;
      break;
    }

    // Invalid 0x00 stuffed marker outside entropy scan or nested SOI fail closed
    if (marker == 0x00 || marker == 0xD8) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'Could not read this JPEG photo safely.',
      );
    }

    // Standalone restart markers RST0..RST7 without length field
    if (marker >= 0xD0 && marker <= 0xD7) {
      out.addByte(0xFF);
      out.addByte(marker);
      continue;
    }

    // Standalone TEM (0x01) has no length field — strip (not allowlisted)
    if (marker == 0x01) {
      continue;
    }

    if (offset + 2 > raw.length) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This JPEG photo appears incomplete.',
      );
    }

    final int segLen = (raw[offset] << 8) | raw[offset + 1];
    if (segLen < 2 || offset + segLen > raw.length) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This JPEG photo appears incomplete.',
      );
    }

    // SOS (Start of Scan): copy SOS header + entropy-coded scan bytes up to next marker
    if (marker == 0xDA) {
      sawSos = true;
      out.addByte(0xFF);
      out.addByte(0xDA);
      out.add(Uint8List.sublistView(raw, offset, offset + segLen));
      offset += segLen;

      final int scanStart = offset;
      bool foundNextMarker = false;
      while (offset < raw.length) {
        if (raw[offset] == 0xFF) {
          final int ffPos = offset;
          while (offset < raw.length && raw[offset] == 0xFF) {
            offset++;
          }
          if (offset >= raw.length) {
            throw const ImageValidationException(
              'IMAGE_MALFORMED',
              'This JPEG photo appears incomplete.',
            );
          }
          final int next = raw[offset];
          if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
            offset++;
            continue;
          }
          // Found next real JPEG marker after entropy scan
          out.add(Uint8List.sublistView(raw, scanStart, ffPos));
          offset = ffPos;
          foundNextMarker = true;
          break;
        }
        offset++;
      }
      if (!foundNextMarker) {
        throw const ImageValidationException(
          'IMAGE_MALFORMED',
          'This JPEG photo appears incomplete.',
        );
      }
      continue;
    }

    final Uint8List payload =
        Uint8List.sublistView(raw, offset + 2, offset + segLen);
    if (_isAllowedJpegSegment(marker, payload)) {
      out.addByte(0xFF);
      out.addByte(marker);
      out.add(Uint8List.sublistView(raw, offset, offset + segLen));
    }
    offset += segLen;
  }

  if (!sawEoi || !sawSos) {
    throw const ImageValidationException(
      'IMAGE_MALFORMED',
      'This JPEG photo appears incomplete.',
    );
  }
  return out.takeBytes();
}

/// Strict PNG rendering-chunk allowlist matching Tier-1 `crates/adapter-blossom-security`.
const Set<String> _allowedPngChunks = <String>{
  'IHDR',
  'PLTE',
  'IDAT',
  'IEND',
  'tRNS',
  'gAMA',
  'cHRM',
  'sRGB',
  'iCCP',
  'bKGD',
  'pHYs',
};

Uint8List _stripPngMetadata(Uint8List raw) {
  final ByteData view = ByteData.sublistView(raw);
  final BytesBuilder out = BytesBuilder(copy: true);
  out.add(Uint8List.sublistView(raw, 0, 8));

  int offset = 8;
  bool sawIhdr = false;
  bool sawIdat = false;
  bool sawIend = false;

  while (offset < raw.length) {
    if (offset + 12 > raw.length) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This PNG photo appears incomplete.',
      );
    }

    final int chunkLen = view.getUint32(offset, Endian.big);
    if (chunkLen < 0 || chunkLen > raw.length - offset - 12) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This PNG photo appears incomplete.',
      );
    }

    final int t0 = raw[offset + 4];
    final int t1 = raw[offset + 5];
    final int t2 = raw[offset + 6];
    final int t3 = raw[offset + 7];
    if (!_isAsciiLetter(t0) ||
        !_isAsciiLetter(t1) ||
        !_isAsciiLetter(t2) ||
        !_isAsciiLetter(t3)) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'Could not read this PNG photo safely.',
      );
    }
    final String chunkType = String.fromCharCodes(<int>[t0, t1, t2, t3]);
    final int totalChunkBytes = 12 + chunkLen;

    if (!sawIhdr) {
      if (chunkType != 'IHDR' || chunkLen != 13) {
        throw const ImageValidationException(
          'IMAGE_MALFORMED',
          'Could not read this PNG photo safely.',
        );
      }
      sawIhdr = true;
    } else if (chunkType == 'IHDR') {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'Could not read this PNG photo safely.',
      );
    }

    if (chunkType == 'IDAT') {
      sawIdat = true;
    }

    if (chunkType == 'IEND') {
      if (chunkLen != 0) {
        throw const ImageValidationException(
          'IMAGE_MALFORMED',
          'Could not read this PNG photo safely.',
        );
      }
      out.add(Uint8List.sublistView(raw, offset, offset + totalChunkBytes));
      sawIend = true;
      break;
    }

    if (_allowedPngChunks.contains(chunkType)) {
      out.add(Uint8List.sublistView(raw, offset, offset + totalChunkBytes));
    }

    offset += totalChunkBytes;
  }

  if (!sawIhdr || !sawIdat || !sawIend) {
    throw const ImageValidationException(
      'IMAGE_MALFORMED',
      'This PNG photo appears incomplete.',
    );
  }
  return out.takeBytes();
}

bool _isAsciiLetter(int byte) =>
    (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A);

/// Strict RFC 9649 WebP rendering-chunk allowlist matching Tier-1 `crates/adapter-blossom-security`.
const Set<String> _allowedWebpChunks = <String>{
  'VP8 ',
  'VP8L',
  'VP8X',
  'ALPH',
  'ANIM',
  'ANMF',
  'ICCP',
};

Uint8List _stripWebpMetadata(Uint8List raw) {
  final ByteData view = ByteData.sublistView(raw);
  final int riffPayloadSize = view.getUint32(4, Endian.little);
  if (riffPayloadSize < 4 || riffPayloadSize > raw.length - 8) {
    throw const ImageValidationException(
      'IMAGE_MALFORMED',
      'This WebP photo appears incomplete.',
    );
  }

  final int endLimit = 8 + riffPayloadSize;
  final BytesBuilder chunksOut = BytesBuilder(copy: true);
  int offset = 12;
  bool sawImageFrame = false;

  while (offset < endLimit) {
    if (offset + 8 > endLimit) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This WebP photo appears incomplete.',
      );
    }
    final String fourCc = String.fromCharCodes(
      Uint8List.sublistView(raw, offset, offset + 4),
    );
    final int chunkSize = view.getUint32(offset + 4, Endian.little);
    final int remaining = endLimit - offset - 8;
    if (chunkSize < 0 || chunkSize > remaining) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This WebP photo appears incomplete.',
      );
    }
    final int pad = chunkSize.isOdd ? 1 : 0;
    if (pad > remaining - chunkSize) {
      throw const ImageValidationException(
        'IMAGE_MALFORMED',
        'This WebP photo appears incomplete.',
      );
    }
    final int paddedSize = chunkSize + pad;

    if (!_allowedWebpChunks.contains(fourCc)) {
      offset += 8 + paddedSize;
      continue;
    }

    if (fourCc == 'VP8 ' || fourCc == 'VP8L' || fourCc == 'ANMF') {
      sawImageFrame = true;
    }

    if (fourCc == 'VP8X') {
      if (chunkSize != 10) {
        throw const ImageValidationException(
          'IMAGE_MALFORMED',
          'Could not read this WebP photo safely.',
        );
      }
      // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) flags in VP8X header
      final Uint8List vp8xCopy = Uint8List.fromList(
        Uint8List.sublistView(raw, offset, offset + 8 + paddedSize),
      );
      vp8xCopy[8] = vp8xCopy[8] & ~(0x08 | 0x04);
      chunksOut.add(vp8xCopy);
    } else {
      chunksOut.add(
        Uint8List.sublistView(raw, offset, offset + 8 + paddedSize),
      );
    }

    offset += 8 + paddedSize;
  }

  if (!sawImageFrame) {
    throw const ImageValidationException(
      'IMAGE_MALFORMED',
      'Could not read this WebP photo safely.',
    );
  }

  final Uint8List keptChunks = chunksOut.takeBytes();
  final int newRiffSize = 4 + keptChunks.length;
  final Uint8List result = Uint8List(8 + newRiffSize);
  // 'RIFF'
  result[0] = 0x52;
  result[1] = 0x49;
  result[2] = 0x46;
  result[3] = 0x46;
  ByteData.sublistView(result).setUint32(4, newRiffSize, Endian.little);
  // 'WEBP'
  result[8] = 0x57;
  result[9] = 0x45;
  result[10] = 0x42;
  result[11] = 0x50;
  result.setRange(12, result.length, keptChunks);
  return result;
}

const List<int> _sha256K = <int>[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

int _rotr32(int x, int n) =>
    (((x & 0xFFFFFFFF) >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF;

/// Zero-dependency pure-Dart FIPS 180-4 SHA-256 returning canonical 64-char lowercase hex.
///
/// Used to derive content-addressed `blossom://<sha256>` preview refs for EXIF-stripped
/// Market listing photos without adding third-party packages (`SEC-FT2-04`, `ADR-0002`).
String sha256Hex(Uint8List bytes) {
  final int origLen = bytes.length;
  final int padZeroLen = (55 - (origLen % 64) + 64) % 64;
  final int totalLen = origLen + 1 + padZeroLen + 8;
  final Uint8List padded = Uint8List(totalLen);
  padded.setRange(0, origLen, bytes);
  padded[origLen] = 0x80;
  final int bitLenHi = origLen ~/ 0x20000000;
  final int bitLenLo = (origLen << 3) & 0xFFFFFFFF;
  final ByteData tail = ByteData.sublistView(padded, totalLen - 8, totalLen);
  tail.setUint32(0, bitLenHi, Endian.big);
  tail.setUint32(4, bitLenLo, Endian.big);

  int h0 = 0x6a09e667;
  int h1 = 0xbb67ae85;
  int h2 = 0x3c6ef372;
  int h3 = 0xa54ff53a;
  int h4 = 0x510e527f;
  int h5 = 0x9b05688c;
  int h6 = 0x1f83d9ab;
  int h7 = 0x5be0cd19;
  final Uint32List w = Uint32List(64);
  final ByteData view = ByteData.sublistView(padded);

  for (int offset = 0; offset < totalLen; offset += 64) {
    for (int i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, Endian.big);
    }
    for (int i = 16; i < 64; i++) {
      final int s0 = _rotr32(w[i - 15], 7) ^
          _rotr32(w[i - 15], 18) ^
          ((w[i - 15] & 0xFFFFFFFF) >> 3);
      final int s1 = _rotr32(w[i - 2], 17) ^
          _rotr32(w[i - 2], 19) ^
          ((w[i - 2] & 0xFFFFFFFF) >> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF;
    }

    int a = h0;
    int b = h1;
    int c = h2;
    int d = h3;
    int e = h4;
    int f = h5;
    int g = h6;
    int h = h7;

    for (int i = 0; i < 64; i++) {
      final int s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25);
      final int ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g);
      final int temp1 = (h + s1 + ch + _sha256K[i] + w[i]) & 0xFFFFFFFF;
      final int s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22);
      final int maj = (a & b) ^ (a & c) ^ (b & c);
      final int temp2 = (s0 + maj) & 0xFFFFFFFF;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) & 0xFFFFFFFF;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & 0xFFFFFFFF;
    }

    h0 = (h0 + a) & 0xFFFFFFFF;
    h1 = (h1 + b) & 0xFFFFFFFF;
    h2 = (h2 + c) & 0xFFFFFFFF;
    h3 = (h3 + d) & 0xFFFFFFFF;
    h4 = (h4 + e) & 0xFFFFFFFF;
    h5 = (h5 + f) & 0xFFFFFFFF;
    h6 = (h6 + g) & 0xFFFFFFFF;
    h7 = (h7 + h) & 0xFFFFFFFF;
  }

  final StringBuffer hex = StringBuffer();
  for (final int word in <int>[h0, h1, h2, h3, h4, h5, h6, h7]) {
    hex.write(word.toRadixString(16).padLeft(8, '0'));
  }
  return hex.toString();
}
