/// Tier-2 Pure-FOSS CameraX + ZXing QR Scanner Bridge (`org.kijiji.community/qr_scanner`,
/// `ADR-0002` Sprint J Addendum, `SEC-SJ-02`, `DC-SJ-02`).
///
/// Decouples Tier-3 Presentation (`lib/presentation/**`) from Tier-1
/// `lib/core/security/native_security_channels.dart` (`DAG-03`) and enforces
/// defense-in-depth mode-partitioned payload sanitization mirroring Kotlin.

import 'dart:convert' show utf8;
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../core/security/native_security_channels.dart'
    show QrScannerChannel, QrScannerChannelResponse, safeZeroizeBytes;
import 'app_runtime_facade.dart';

/// Strictly partitioned QR scanning modes (`SEC-SJ-02`).
enum QrScanMode {
  payment('payment'),
  join('join'),
  admin('admin'),
  contact('contact'),
  recoveryKey('recovery_key');

  const QrScanMode(this.wireName);
  final String wireName;
}

/// Typed outcome of a QR scan attempt.
enum QrScanStatus {
  success,
  cancelled,
  permissionDenied,
  cameraUnavailable,
  payloadRejected,
  keyInWrongMode,
}

/// Typed, sanitized QR scan result.
///
/// For [QrScanMode.recoveryKey], sensitive key material is delivered exclusively in
/// [secretBytes] (zeroizable mutable [Uint8List]) and NEVER placed in [payload].
/// Callers MUST invoke [wipeSecretBytes] inside a `finally` block.
class QrScanResult {
  QrScanResult({
    required this.status,
    this.payload,
    this.secretBytes,
    this.errorCode,
  });

  final QrScanStatus status;
  final String? payload;
  final Uint8List? secretBytes;
  final String? errorCode;

  bool get isSuccess => status == QrScanStatus.success;
  bool get isCancelled => status == QrScanStatus.cancelled;

  void wipeSecretBytes() {
    safeZeroizeBytes(secretBytes);
  }

  @override
  String toString() =>
      'QrScanResult(status: $status, hasPayload: ${payload != null && payload!.isNotEmpty}, '
      'hasSecretBytes: ${secretBytes != null && secretBytes!.isNotEmpty}, '
      'errorCode: $errorCode)';
}

/// Replaceable transport for deterministic offline widget tests.
abstract class QrScannerTransport {
  Future<QrScannerChannelResponse> scanQr({required String mode});
}

class _ChannelQrScannerTransport implements QrScannerTransport {
  const _ChannelQrScannerTransport();

  static const QrScannerChannel _channel = QrScannerChannel();

  @override
  Future<QrScannerChannelResponse> scanQr({required String mode}) =>
      _channel.scanQr(mode: mode);
}

/// Tier-2 QR Scanner Bridge enforcing `SEC-SJ-02` mode-partitioned allowlists.
class QrScannerBridge {
  QrScannerBridge({QrScannerTransport? transport})
      : _transport = transport ?? const _ChannelQrScannerTransport();

  static final QrScannerBridge shared = QrScannerBridge();

  static const int maxPayloadLength = 2048;

  /// Optional test hook allowing deterministic offline scanner simulation.
  @visibleForTesting
  static Future<QrScanResult> Function(QrScanMode mode)? testScanOverride;

  /// True when a deterministic test scanner override is active.
  bool get hasCustomScannerOverride => testScanOverride != null;

  final QrScannerTransport _transport;

  /// Launches the pure-FOSS CameraX + ZXing QR scanner in [mode] and validates
  /// any returned payload fail-closed against [mode]'s allowlist (`SEC-SJ-02`).
  Future<QrScanResult> scanQr(QrScanMode mode) async {
    final Future<QrScanResult> Function(QrScanMode mode)? override =
        testScanOverride;
    if (override != null) {
      return override(mode);
    }

    final QrScannerChannelResponse raw = await _transport.scanQr(
      mode: mode.wireName,
    );
    if (raw.cancelled) {
      raw.wipeSecretBytes();
      return QrScanResult(status: QrScanStatus.cancelled);
    }
    if (raw.errorCode != null) {
      raw.wipeSecretBytes();
      return _resultFromErrorCode(raw.errorCode!);
    }

    if (mode == QrScanMode.recoveryKey) {
      return _sanitizeRecoveryKeyResponse(raw);
    }

    // Non-recovery modes must NEVER accept raw secret byte handoffs.
    if (raw.secretBytes != null) {
      raw.wipeSecretBytes();
      return QrScanResult(
        status: QrScanStatus.keyInWrongMode,
        errorCode: 'QR_KEY_IN_WRONG_MODE',
      );
    }

    return sanitizePayloadForMode(raw.text ?? '', mode);
  }

  static QrScanResult _resultFromErrorCode(String code) {
    switch (code.trim().toUpperCase()) {
      case 'CAMERA_PERMISSION_DENIED':
        return QrScanResult(
          status: QrScanStatus.permissionDenied,
          errorCode: 'CAMERA_PERMISSION_DENIED',
        );
      case 'CAMERA_UNAVAILABLE':
        return QrScanResult(
          status: QrScanStatus.cameraUnavailable,
          errorCode: 'CAMERA_UNAVAILABLE',
        );
      case 'QR_KEY_IN_WRONG_MODE':
        return QrScanResult(
          status: QrScanStatus.keyInWrongMode,
          errorCode: 'QR_KEY_IN_WRONG_MODE',
        );
      case 'QR_PAYLOAD_REJECTED':
      default:
        return QrScanResult(
          status: QrScanStatus.payloadRejected,
          errorCode: 'QR_PAYLOAD_REJECTED',
        );
    }
  }

  static bool _hasForbiddenChars(String s, {bool allowSingleSpaces = false}) {
    for (int i = 0; i < s.length; i++) {
      final int c = s.codeUnitAt(i);
      if (c <= 0x1F || (c >= 0x7F && c <= 0x9F)) {
        return true;
      }
      if (c == 0x20) {
        if (!allowSingleSpaces) return true;
        continue;
      }
      if (c == 0x3C || c == 0x3E || c == 0x5C) {
        // `<`, `>`, `\`
        return true;
      }
      if ((c >= 0x200B && c <= 0x200F) ||
          (c >= 0x202A && c <= 0x202E) ||
          (c >= 0x2066 && c <= 0x2069) ||
          c == 0x061C ||
          c == 0xFEFF) {
        return true;
      }
    }
    return false;
  }

  /// Detects private Nostr secrets (`nsec1`/`ncryptsec1`) or 12/24-word mnemonic-like
  /// payloads so non-recovery modes ALWAYS fail closed with `QR_KEY_IN_WRONG_MODE`.
  static bool looksLikeSecretKeyOrSeed(String raw) {
    final String lower = raw.trim().toLowerCase();
    if (lower.isEmpty) return false;
    final String stripped =
        lower.startsWith('nostr:') ? lower.substring('nostr:'.length) : lower;
    if (stripped.startsWith('nsec1') || stripped.startsWith('ncryptsec1')) {
      return true;
    }
    // 12 or 24 lowercase alphabetic words separated by whitespace -> probable BIP-39 seed.
    final List<String> words = lower
        .split(RegExp(r'\s+'))
        .where((String w) => w.isNotEmpty)
        .toList(growable: false);
    if (words.length == 12 || words.length == 24) {
      bool allAlpha = true;
      for (final String w in words) {
        if (w.length < 2 || w.length > 12) {
          allAlpha = false;
          break;
        }
        for (int i = 0; i < w.length; i++) {
          final int c = w.codeUnitAt(i);
          if (c < 0x61 || c > 0x7A) {
            allAlpha = false;
            break;
          }
        }
        if (!allAlpha) break;
      }
      if (allAlpha) return true;
    }
    return false;
  }

  static final RegExp _invHex32Pattern = RegExp(r'^inv_[0-9a-f]{32}$');
  static final RegExp _bech32TokenPattern = RegExp(r'^[a-z0-9]{16,}$');

  /// Validates a strict `nostr+community://<valid-public-fqdn>?invite=inv_<32-hex>` URI
  /// (`SEC-SJ-02`, `SEC-SJ-03`).
  static String? sanitizeCommunityJoinQrUri(String raw) {
    final String trimmed = raw.trim();
    if (trimmed.isEmpty ||
        trimmed.length > maxPayloadLength ||
        _hasForbiddenChars(trimmed)) {
      return null;
    }
    final String lower = trimmed.toLowerCase();
    if (!lower.startsWith('nostr+community://')) {
      return null;
    }
    if (lower.contains('poll_secret') ||
        lower.contains('nsec1') ||
        lower.contains('ncryptsec1')) {
      return null;
    }
    if (trimmed.contains('#')) {
      return null;
    }
    final String afterScheme = trimmed.substring('nostr+community://'.length);
    final int qIdx = afterScheme.indexOf('?');
    if (qIdx <= 0 || qIdx != afterScheme.lastIndexOf('?')) {
      return null;
    }
    final String authority = afterScheme.substring(0, qIdx);
    final String query = afterScheme.substring(qIdx + 1);
    if (authority.isEmpty ||
        authority.contains('@') ||
        authority.contains(':') ||
        authority.contains('/') ||
        authority.contains('[') ||
        authority.contains(']')) {
      return null;
    }
    final String host = authority.toLowerCase();
    if (!AppRuntimeFacade.isValidPublicFqdn(host)) {
      return null;
    }
    // Strict single query param: `invite=inv_<32-hex>` (no extra params)
    if (query.contains('&')) {
      return null;
    }
    const String prefix = 'invite=';
    if (!query.startsWith(prefix)) {
      return null;
    }
    final String inviteVal = query.substring(prefix.length);
    if (!_invHex32Pattern.hasMatch(inviteVal)) {
      return null;
    }
    return 'nostr+community://$host?invite=$inviteVal';
  }

  static QrScanResult _sanitizeRecoveryKeyResponse(
    QrScannerChannelResponse raw,
  ) {
    Uint8List? candidateBytes;
    try {
      if (raw.secretBytes != null) {
        candidateBytes = Uint8List.fromList(raw.secretBytes!);
        raw.wipeSecretBytes();
      } else if (raw.text != null && raw.text!.trim().isNotEmpty) {
        candidateBytes = Uint8List.fromList(utf8.encode(raw.text!.trim()));
      } else {
        return QrScanResult(
          status: QrScanStatus.payloadRejected,
          errorCode: 'QR_PAYLOAD_REJECTED',
        );
      }

      if (candidateBytes.isEmpty || candidateBytes.length > maxPayloadLength) {
        return QrScanResult(
          status: QrScanStatus.payloadRejected,
          errorCode: 'QR_PAYLOAD_REJECTED',
        );
      }

      // Validate printable lowercase/uppercase ASCII bech32 prefix strictly on bytes.
      for (int i = 0; i < candidateBytes.length; i++) {
        final int b = candidateBytes[i];
        if (b < 0x21 || b > 0x7E || b == 0x3C || b == 0x3E || b == 0x5C) {
          return QrScanResult(
            status: QrScanStatus.payloadRejected,
            errorCode: 'QR_PAYLOAD_REJECTED',
          );
        }
      }

      bool startsWithAsciiFolded(Uint8List buf, String prefix) {
        if (buf.length <= prefix.length + 10) return false;
        for (int i = 0; i < prefix.length; i++) {
          int b = buf[i];
          if (b >= 0x41 && b <= 0x5A) b += 0x20;
          if (b != prefix.codeUnitAt(i)) return false;
        }
        return true;
      }

      final bool isNcryptsec = startsWithAsciiFolded(candidateBytes, 'ncryptsec1');
      final bool isNsec = startsWithAsciiFolded(candidateBytes, 'nsec1');
      if (!isNcryptsec && !isNsec) {
        return QrScanResult(
          status: QrScanStatus.payloadRejected,
          errorCode: 'QR_PAYLOAD_REJECTED',
        );
      }

      final Uint8List transferred = candidateBytes;
      candidateBytes = null;
      return QrScanResult(
        status: QrScanStatus.success,
        secretBytes: transferred,
      );
    } finally {
      safeZeroizeBytes(candidateBytes);
    }
  }

  /// Pure-Dart mode-partitioned QR payload sanitizer (`SEC-SJ-02`).
  static QrScanResult sanitizePayloadForMode(String raw, QrScanMode mode) {
    final String trimmed = raw.trim();
    if (trimmed.isEmpty || trimmed.length > maxPayloadLength) {
      return QrScanResult(
        status: QrScanStatus.payloadRejected,
        errorCode: 'QR_PAYLOAD_REJECTED',
      );
    }

    if (mode != QrScanMode.recoveryKey && looksLikeSecretKeyOrSeed(trimmed)) {
      return QrScanResult(
        status: QrScanStatus.keyInWrongMode,
        errorCode: 'QR_KEY_IN_WRONG_MODE',
      );
    }

    if (_hasForbiddenChars(trimmed)) {
      return QrScanResult(
        status: QrScanStatus.payloadRejected,
        errorCode: 'QR_PAYLOAD_REJECTED',
      );
    }

    final String lower = trimmed.toLowerCase();

    switch (mode) {
      case QrScanMode.payment:
        if (lower.startsWith('lightning:') ||
            lower.startsWith('bitcoin:') ||
            lower.startsWith('spark:') ||
            lower.startsWith('sparkrt:')) {
          final int colonIdx = trimmed.indexOf(':');
          if (colonIdx <= 0 || colonIdx + 4 >= trimmed.length) {
            return QrScanResult(
              status: QrScanStatus.payloadRejected,
              errorCode: 'QR_PAYLOAD_REJECTED',
            );
          }
          if (trimmed.contains('#')) {
            return QrScanResult(
              status: QrScanStatus.payloadRejected,
              errorCode: 'QR_PAYLOAD_REJECTED',
            );
          }
          return QrScanResult(status: QrScanStatus.success, payload: trimmed);
        }
        if (lower.startsWith('lnbcrt') ||
            lower.startsWith('lnbc') ||
            lower.startsWith('lnurl1') ||
            lower.startsWith('sparkrt1') ||
            lower.startsWith('spark1') ||
            lower.startsWith('bc1') ||
            lower.startsWith('bcrt1')) {
          if (trimmed.length < 16) {
            return QrScanResult(
              status: QrScanStatus.payloadRejected,
              errorCode: 'QR_PAYLOAD_REJECTED',
            );
          }
          return QrScanResult(status: QrScanStatus.success, payload: trimmed);
        }
        final String? lud16 = AppRuntimeFacade.validateLud16FormatStrict(trimmed);
        if (lud16 != null) {
          return QrScanResult(status: QrScanStatus.success, payload: lud16);
        }
        return QrScanResult(
          status: QrScanStatus.payloadRejected,
          errorCode: 'QR_PAYLOAD_REJECTED',
        );

      case QrScanMode.join:
        final String? joinUri = sanitizeCommunityJoinQrUri(trimmed);
        if (joinUri == null) {
          return QrScanResult(
            status: QrScanStatus.payloadRejected,
            errorCode: 'QR_PAYLOAD_REJECTED',
          );
        }
        return QrScanResult(status: QrScanStatus.success, payload: joinUri);

      case QrScanMode.admin:
        final String? adminUri =
            AdminLoginDeepLinkBridge.sanitizeAdminLoginUri(trimmed);
        if (adminUri == null) {
          return QrScanResult(
            status: QrScanStatus.payloadRejected,
            errorCode: 'QR_PAYLOAD_REJECTED',
          );
        }
        return QrScanResult(status: QrScanStatus.success, payload: adminUri);

      case QrScanMode.contact:
        final String strippedNostr =
            lower.startsWith('nostr:') ? lower.substring('nostr:'.length) : lower;
        if (strippedNostr.startsWith('npub1') &&
            _bech32TokenPattern.hasMatch(strippedNostr)) {
          return QrScanResult(
            status: QrScanStatus.success,
            payload: strippedNostr,
          );
        }
        final String? contactLud16 =
            AppRuntimeFacade.validateLud16FormatStrict(trimmed);
        if (contactLud16 != null) {
          return QrScanResult(
            status: QrScanStatus.success,
            payload: contactLud16,
          );
        }
        return QrScanResult(
          status: QrScanStatus.payloadRejected,
          errorCode: 'QR_PAYLOAD_REJECTED',
        );

      case QrScanMode.recoveryKey:
        return _sanitizeRecoveryKeyResponse(
          QrScannerChannelResponse(text: trimmed),
        );
    }
  }
}
