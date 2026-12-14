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
    if (dart.library.js_interop) 'image_picker_web.dart' as platform_picker;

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
        rawBytes.fillRange(0, rawBytes.length, 0);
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
