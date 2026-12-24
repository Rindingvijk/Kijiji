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

import 'dart:convert' show base64Decode;
import 'dart:typed_data';

import 'image_picker_stub.dart'
    if (dart.library.js_interop) 'image_picker_web.dart'
    if (dart.library.io) 'image_picker_io.dart' as platform_picker;

/// Maximum accepted final sanitized/compressed image size (2 MiB).
const int maxProfileImageBytes = 2 * 1024 * 1024;

/// Maximum accepted remote Class `B-1` Blossom image fetch size (5 MiB),
/// matching Rust/relay `MEDIA_IMAGE_MAX_BYTES` (`CR-A-C1`).
const int maxBlossomFetchImageBytes = 5 * 1024 * 1024;

/// Maximum raw file size accepted before client-side downscale/compression (15 MiB).
/// Matches Android `MediaPickerBridge.kt` (`MAX_RAW_READ_BYTES = 15 * 1024 * 1024`).
const int maxRawUploadImageBytes = 15 * 1024 * 1024;

/// Maximum longest-edge pixel dimension after client-side downscale (`1600px`).
/// Matches Android `MediaPickerBridge.kt` (`MAX_DIMENSION_PX = 1600`).
const int maxCompressedImageDimensionPx = 1600;

/// Maximum decoded source image dimension accepted before rejecting decompression bombs.
/// Matches Android `MediaPickerBridge.kt` (`MAX_SOURCE_DIMENSION_PX = 16_384`).
const int maxSourceImageDimensionPx = 16384;

/// Maximum decoded total pixel count (100 MP) enforced BEFORE browser `<img>` decode (`SEC-MKT-01`).
const int maxTotalImagePixels = 100 * 1000 * 1000;

/// Quality ladder used by Web `<canvas>` JPEG compression to target `<= 2 MiB`.
const List<double> webCompressionQualitySteps = <double>[
  0.85,
  0.72,
  0.58,
  0.45,
];

/// Returns `true` iff [width] and [height] are positive, within [maxSourceImageDimensionPx],
/// and within the 100 MP [maxTotalImagePixels] decompression-bomb ceiling (`SEC-MKT-01`).
bool areImageDimensionsWithinSafeLimits(int width, int height) {
  if (width <= 0 || height <= 0) {
    return false;
  }
  if (width > maxSourceImageDimensionPx || height > maxSourceImageDimensionPx) {
    return false;
  }
  return width * height <= maxTotalImagePixels;
}

/// Pure-Dart header-only image dimension parser (`SEC-MKT-01`) supporting:
/// - PNG (`IHDR` chunk)
/// - JPEG (`SOF0`..`SOF15` excluding `DHT` `0xC4`, `JPG` `0xC8`, `DAC` `0xCC`)
/// - WebP (`VP8 `, `VP8L`, `VP8X`)
///
/// Inspects ONLY container headers without decompressing pixel payloads so
/// oversized decompression bombs are rejected fail-closed BEFORE browser `<img>` decode.
/// Returns `null` if the header is missing, truncated, malformed, or unsupported.
({int width, int height})? extractImageDimensionsFromHeader(Uint8List bytes) {
  if (_isPng(bytes)) {
    return _extractPngDimensions(bytes);
  }
  if (_isJpeg(bytes)) {
    return _extractJpegDimensions(bytes);
  }
  if (_isWebp(bytes)) {
    return _extractWebpDimensions(bytes);
  }
  return null;
}

({int width, int height})? _extractPngDimensions(Uint8List bytes) {
  if (bytes.length < 24) return null;
  final ByteData view = ByteData.sublistView(bytes);
  final int ihdrLen = view.getUint32(8, Endian.big);
  // IHDR chunk length MUST be 13 and chunk type MUST be 'IHDR'.
  if (ihdrLen != 13 ||
      bytes[12] != 0x49 || // I
      bytes[13] != 0x48 || // H
      bytes[14] != 0x44 || // D
      bytes[15] != 0x52) {
    return null;
  }
  final int width = view.getUint32(16, Endian.big);
  final int height = view.getUint32(20, Endian.big);
  if (width <= 0 || height <= 0) return null;
  return (width: width, height: height);
}

({int width, int height})? _extractJpegDimensions(Uint8List bytes) {
  int offset = 2;
  while (offset < bytes.length) {
    if (bytes[offset] != 0xFF) return null;
    while (offset < bytes.length && bytes[offset] == 0xFF) {
      offset++;
    }
    if (offset >= bytes.length) return null;

    final int marker = bytes[offset++];
    // Stop at EOI, SOS, nested SOI, or invalid stuffed zero outside scan.
    if (marker == 0xD9 ||
        marker == 0xDA ||
        marker == 0xD8 ||
        marker == 0x00) {
      return null;
    }
    // Standalone markers without a length field (RST0..RST7, TEM).
    if ((marker >= 0xD0 && marker <= 0xD7) || marker == 0x01) {
      continue;
    }

    if (offset + 2 > bytes.length) return null;
    final int segLen = (bytes[offset] << 8) | bytes[offset + 1];
    if (segLen < 2 || offset + segLen > bytes.length) return null;

    // SOF0..SOF15 (0xC0..0xCF) excluding DHT (0xC4), JPG (0xC8), DAC (0xCC).
    final bool isSof = marker >= 0xC0 &&
        marker <= 0xCF &&
        marker != 0xC4 &&
        marker != 0xC8 &&
        marker != 0xCC;
    if (isSof) {
      if (segLen < 7) return null;
      final int height = (bytes[offset + 3] << 8) | bytes[offset + 4];
      final int width = (bytes[offset + 5] << 8) | bytes[offset + 6];
      if (width <= 0 || height <= 0) return null;
      return (width: width, height: height);
    }

    offset += segLen;
  }
  return null;
}

({int width, int height})? _extractWebpDimensions(Uint8List bytes) {
  if (bytes.length < 20) return null;
  final ByteData view = ByteData.sublistView(bytes);
  final int riffPayloadSize = view.getUint32(4, Endian.little);
  if (riffPayloadSize < 4 || riffPayloadSize > bytes.length - 8) {
    return null;
  }
  final int endLimit = 8 + riffPayloadSize;
  int offset = 12;
  int chunksVisited = 0;

  while (offset < endLimit) {
    if (++chunksVisited > 1024 || offset + 8 > endLimit) {
      return null;
    }
    final String fourCc = String.fromCharCodes(
      Uint8List.sublistView(bytes, offset, offset + 4),
    );
    final int chunkSize = view.getUint32(offset + 4, Endian.little);
    final int remaining = endLimit - offset - 8;
    if (chunkSize < 0 || chunkSize > remaining) {
      return null;
    }
    final int payloadStart = offset + 8;

    if (fourCc == 'VP8X') {
      if (chunkSize != 10 || payloadStart + 10 > endLimit) return null;
      final int width = 1 +
          (bytes[payloadStart + 4] |
              (bytes[payloadStart + 5] << 8) |
              (bytes[payloadStart + 6] << 16));
      final int height = 1 +
          (bytes[payloadStart + 7] |
              (bytes[payloadStart + 8] << 8) |
              (bytes[payloadStart + 9] << 16));
      if (width <= 0 || height <= 0) return null;
      return (width: width, height: height);
    }

    if (fourCc == 'VP8L') {
      if (chunkSize < 5 || payloadStart + 5 > endLimit) return null;
      // RFC 9649 §3 lossless signature byte MUST be 0x2F.
      if (bytes[payloadStart] != 0x2F) return null;
      final int bits = view.getUint32(payloadStart + 1, Endian.little);
      final int width = 1 + (bits & 0x3FFF);
      final int height = 1 + ((bits >> 14) & 0x3FFF);
      if (width <= 0 || height <= 0) return null;
      return (width: width, height: height);
    }

    if (fourCc == 'VP8 ') {
      if (chunkSize < 10 || payloadStart + 10 > endLimit) return null;
      // RFC 6386 §9.1: keyframe bit (bit 0) MUST be 0 and start code MUST be 9D 01 2A.
      if ((bytes[payloadStart] & 0x01) != 0 ||
          bytes[payloadStart + 3] != 0x9D ||
          bytes[payloadStart + 4] != 0x01 ||
          bytes[payloadStart + 5] != 0x2A) {
        return null;
      }
      final int width =
          (bytes[payloadStart + 6] | (bytes[payloadStart + 7] << 8)) & 0x3FFF;
      final int height =
          (bytes[payloadStart + 8] | (bytes[payloadStart + 9] << 8)) & 0x3FFF;
      if (width <= 0 || height <= 0) return null;
      return (width: width, height: height);
    }

    if (fourCc == 'ANMF') {
      // RFC 9649 §2.7.1.2: ANMF frame header is 16 bytes; width-1 at [6..8], height-1 at [9..11].
      if (chunkSize < 16 || payloadStart + 16 > endLimit) return null;
      final int width = 1 +
          (bytes[payloadStart + 6] |
              (bytes[payloadStart + 7] << 8) |
              (bytes[payloadStart + 8] << 16));
      final int height = 1 +
          (bytes[payloadStart + 9] |
              (bytes[payloadStart + 10] << 8) |
              (bytes[payloadStart + 11] << 16));
      if (width <= 0 || height <= 0) return null;
      return (width: width, height: height);
    }

    // Strictly monotonic advance (`>= 8` bytes per chunk) skips leading ICCP/EXIF/XMP chunks safely.
    final int pad = chunkSize.isOdd ? 1 : 0;
    if (pad > remaining - chunkSize) {
      return null;
    }
    offset += 8 + chunkSize + pad;
  }

  return null;
}

/// Computes proportional target pixel dimensions bounded by [maxEdge] on the longest edge.
({int width, int height, bool needsScale}) computeScaledImageDimensions(
  int srcWidth,
  int srcHeight, {
  int maxEdge = maxCompressedImageDimensionPx,
}) {
  if (srcWidth <= 0 || srcHeight <= 0 || maxEdge <= 0) {
    return (width: 0, height: 0, needsScale: false);
  }
  final int longest = srcWidth >= srcHeight ? srcWidth : srcHeight;
  if (longest <= maxEdge) {
    return (width: srcWidth, height: srcHeight, needsScale: false);
  }
  final double scale = maxEdge / longest;
  final int targetW = (srcWidth * scale).round().clamp(1, maxEdge);
  final int targetH = (srcHeight * scale).round().clamp(1, maxEdge);
  return (width: targetW, height: targetH, needsScale: true);
}

/// Detects canonical MIME type strictly from JPEG/PNG/WebP magic bytes, or `null` if unsupported.
String? detectSupportedImageMime(Uint8List rawBytes) {
  if (_isJpeg(rawBytes)) return 'image/jpeg';
  if (_isPng(rawBytes)) return 'image/png';
  if (_isWebp(rawBytes)) return 'image/webp';
  return null;
}

/// Decodes a `data:image/jpeg;base64,...` data URL produced by Web `<canvas>.toDataURL`.
/// Returns a mutable [Uint8List] or `null` if malformed/non-JPEG.
Uint8List? decodeJpegDataUrlBytes(String dataUrl) {
  const String prefix = 'data:image/jpeg;base64,';
  if (!dataUrl.startsWith(prefix)) {
    return null;
  }
  final String encoded = dataUrl.substring(prefix.length);
  if (encoded.isEmpty) {
    return null;
  }
  try {
    return Uint8List.fromList(base64Decode(encoded));
  } on FormatException {
    return null;
  }
}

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

/// Fail-closed device/platform photo-picker error thrown by platform picker bridges.
///
/// Extends [ImageValidationException] (and therefore [FormatException]) so both
/// `on ImagePickerException` and existing `on ImageValidationException` handlers
/// receive calm, human-readable copy and [errorCode] without silently returning `null`.
class ImagePickerException extends ImageValidationException {
  const ImagePickerException(super.errorCode, super.message);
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

/// Validates magic bytes + size ceiling (<= [maxBytes], default 2 MiB; 5 MiB for
/// Class `B-1` fetches per `CR-A-C1`) + fail-closed 100 MP decompression-bomb
/// dimension cap (`MED-04`, `SEC-SA-03`) and strips EXIF/IPTC/XMP/comment metadata.
///
/// Fails closed with [ImageValidationException] for empty, oversized, malformed,
/// unverifiable-dimension, or disallowed formats (SVG, HTML, GIF, PDF, text, unknown binary).
PickedProfileImage sanitizePickedImageBytes(
  Uint8List rawBytes, {
  int maxBytes = maxProfileImageBytes,
}) {
  if (rawBytes.isEmpty) {
    throw const ImageValidationException(
      'IMAGE_EMPTY',
      'That photo file is empty. Please choose a different image.',
    );
  }
  final int effectiveMaxBytes = maxBytes <= 0 ? maxProfileImageBytes : maxBytes;
  if (rawBytes.length > effectiveMaxBytes) {
    throw const ImageValidationException(
      'IMAGE_TOO_LARGE',
      'Photo is too large. Please choose a JPEG, PNG, or WebP image under 2 MB.',
    );
  }

  // Fail-fast on verifiable pre-strip decompression bombs (> 16384px edge or > 100 MP).
  final ({int width, int height})? preDims =
      extractImageDimensionsFromHeader(rawBytes);
  if (preDims != null &&
      !areImageDimensionsWithinSafeLimits(preDims.width, preDims.height)) {
    throw const ImageValidationException(
      'IMAGE_TOO_LARGE',
      'That photo is too large to open safely. Please choose a smaller photo.',
    );
  }

  if (_isJpeg(rawBytes)) {
    final Uint8List stripped = _stripJpegMetadata(rawBytes);
    _assertImageHeaderDimensionsWithinCap(stripped);
    return PickedProfileImage(
      bytes: stripped,
      mimeType: 'image/jpeg',
      metadataStripped: true,
    );
  }

  if (_isPng(rawBytes)) {
    final Uint8List stripped = _stripPngMetadata(rawBytes);
    _assertImageHeaderDimensionsWithinCap(stripped);
    return PickedProfileImage(
      bytes: stripped,
      mimeType: 'image/png',
      metadataStripped: true,
    );
  }

  if (_isWebp(rawBytes)) {
    final Uint8List stripped = _stripWebpMetadata(rawBytes);
    _assertImageHeaderDimensionsWithinCap(stripped);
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

void _assertImageHeaderDimensionsWithinCap(Uint8List bytes) {
  final ({int width, int height})? dims =
      extractImageDimensionsFromHeader(bytes);
  if (dims == null) {
    throw const ImageValidationException(
      'IMAGE_INVALID_FORMAT',
      'Unable to verify image dimensions safely.',
    );
  }
  if (!areImageDimensionsWithinSafeLimits(dims.width, dims.height)) {
    throw const ImageValidationException(
      'IMAGE_TOO_LARGE',
      'That photo is too large to open safely. Please choose a smaller photo.',
    );
  }
}

/// Non-throwing wrapper returning `null` if [rawBytes] fails validation.
PickedProfileImage? trySanitizePickedImageBytes(
  Uint8List rawBytes, {
  int maxBytes = maxProfileImageBytes,
}) {
  try {
    return sanitizePickedImageBytes(rawBytes, maxBytes: maxBytes);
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
