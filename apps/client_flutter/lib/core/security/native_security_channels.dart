/// Tier-1 Native Security Platform Channel Clients (`ARCH-M2S1-001` §2, §4).
///
/// Strictly confined inside Tier-1 `lib/core/security/**` so Tier-3
/// `lib/presentation/**` retains ZERO direct platform-channel or Tier-1 security
/// imports (`DAG-03`). Consumed strictly by Tier-2 `lib/application/**`.

import 'dart:typed_data';

import 'package:flutter/services.dart'
    show
        Clipboard,
        ClipboardData,
        MethodCall,
        MethodChannel,
        MissingPluginException,
        PlatformException;

/// Overwrites [bytes] with zeroes in-place when mutable, safely ignoring
/// `UnsupportedError` on read-only typed-data views returned by Android's
/// `StandardMethodCodec` (`_UnmodifiableUint8ArrayView`).
void safeZeroizeBytes(Uint8List? bytes) {
  if (bytes == null || bytes.isEmpty) {
    return;
  }
  try {
    bytes.fillRange(0, bytes.length, 0);
  } on UnsupportedError {
    // Read-only platform StandardMethodCodec view (`_UnmodifiableUint8ArrayView`).
  }
}

/// Transient storage bootstrap payload returned by Android `KeystoreVaultBridge`.
///
/// Callers MUST invoke [wipeKeyBytes] inside a `finally` block immediately after
/// forwarding [masterStorageKeyBytes] to native Rust `configureNativeStorage`.
class KeystoreBootstrapPayload {
  KeystoreBootstrapPayload({
    required this.storageRootDir,
    required this.dbPath,
    required this.masterStorageKeyBytes,
    this.strongBoxBacked = false,
  });

  final String storageRootDir;
  final String dbPath;
  final Uint8List masterStorageKeyBytes;
  final bool strongBoxBacked;

  /// Overwrites every byte of [masterStorageKeyBytes] with zero in-place.
  void wipeKeyBytes() {
    safeZeroizeBytes(masterStorageKeyBytes);
  }

  @override
  String toString() =>
      'KeystoreBootstrapPayload(strongBoxBacked: $strongBoxBacked, '
      'storageRootDir: <REDACTED_PATH>, dbPath: <REDACTED_PATH>, '
      'masterStorageKeyBytes: <REDACTED_MSK>)';
}

/// Tier-1 client for Android Keystore/StrongBox storage-key wrapping channel
/// (`org.kijiji.community/key_custody`, `SEC-M21-01`).
class KeystoreVaultChannel {
  const KeystoreVaultChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'org.kijiji.community/key_custody';
  static const String bootstrapMethodName = 'getOrCreateStorageBootstrap';
  static const String wipeMasterStorageKeyMethodName = 'wipeMasterStorageKey';
  static const int expectedMasterKeyLength = 32;

  final MethodChannel _channel;

  /// Requests hardware-unwrapped 32-byte MSK + private storage paths from Android Keystore.
  ///
  /// Fails closed with `StateError('KEYSTORE_UNAVAILABLE')` on any platform or
  /// validation error with ZERO path, key, or raw exception echo.
  Future<KeystoreBootstrapPayload> getOrCreateStorageBootstrap() async {
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        bootstrapMethodName,
      );
      return parseBootstrapPayload(raw);
    } on StateError {
      rethrow;
    } on Object {
      throw StateError('KEYSTORE_UNAVAILABLE');
    }
  }

  /// Requests Android `KeystoreVaultBridge` to wipe the wrapped Master Storage Key
  /// and delete its AndroidKeyStore wrapping alias during full device reset (`HIGH-04`).
  ///
  /// Gracefully returns `false` on non-Android/unsupported platforms or errors without
  /// echoing paths, keys, or raw platform exceptions.
  Future<bool> wipeMasterStorageKey() async {
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        wipeMasterStorageKeyMethodName,
      );
      return raw == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    } on Object {
      return false;
    }
  }

  /// Validates and parses the decoded platform-channel bootstrap map fail-closed,
  /// copying `masterStorageKeyBytes` into a guaranteed-mutable owned buffer and
  /// safely wiping any mutable input buffer in `finally`.
  static KeystoreBootstrapPayload parseBootstrapPayload(Object? raw) {
    Uint8List? rawKeyBytes;
    Uint8List? ownedKey;
    try {
      if (raw is! Map<Object?, Object?>) {
        throw StateError('KEYSTORE_UNAVAILABLE');
      }

      final Object? rawRoot = raw['storageRootDir'];
      final Object? rawDb = raw['dbPath'];
      final Object? rawKey = raw['masterStorageKeyBytes'];
      final Object? rawStrongBox = raw['strongBoxBacked'];

      if (rawKey is Uint8List) {
        rawKeyBytes = rawKey;
      }

      if (rawRoot is! String ||
          rawDb is! String ||
          rawKey is! Uint8List ||
          (rawStrongBox != null && rawStrongBox is! bool)) {
        throw StateError('KEYSTORE_UNAVAILABLE');
      }

      final String storageRootDir = rawRoot.trim();
      final String dbPath = rawDb.trim();
      if (storageRootDir.isEmpty ||
          dbPath.isEmpty ||
          storageRootDir.codeUnits.contains(0) ||
          dbPath.codeUnits.contains(0) ||
          rawKey.length != expectedMasterKeyLength ||
          _isAllZero(rawKey)) {
        throw StateError('KEYSTORE_UNAVAILABLE');
      }

      // Copy into a guaranteed-mutable owned buffer because Android's
      // `StandardMethodCodec` decodes Kotlin `ByteArray` into a read-only
      // `_UnmodifiableUint8ArrayView` that throws `UnsupportedError` on write.
      ownedKey = Uint8List(rawKey.length)..setAll(0, rawKey);
      final Uint8List transferredKey = ownedKey;
      ownedKey = null;
      return KeystoreBootstrapPayload(
        storageRootDir: storageRootDir,
        dbPath: dbPath,
        masterStorageKeyBytes: transferredKey,
        strongBoxBacked: rawStrongBox == true,
      );
    } on StateError {
      rethrow;
    } on Object {
      throw StateError('KEYSTORE_UNAVAILABLE');
    } finally {
      safeZeroizeBytes(rawKeyBytes);
      safeZeroizeBytes(ownedKey);
    }
  }

  static bool _isAllZero(Uint8List bytes) {
    int acc = 0;
    for (int i = 0; i < bytes.length; i++) {
      acc |= bytes[i];
    }
    return acc == 0;
  }
}

/// Tier-1 client for Android `WindowManager.LayoutParams.FLAG_SECURE` channel
/// (`org.kijiji.community/screen_security`, matching `ScreenSecurityGuard.kt`).
class ScreenSecurityChannel {
  const ScreenSecurityChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'org.kijiji.community/screen_security';
  static const String setFlagSecureMethodName = 'setFlagSecure';
  static const String isFlagSecureEnabledMethodName = 'isFlagSecureEnabled';
  static const String copySensitiveToClipboardMethodName =
      'copySensitiveToClipboard';

  final MethodChannel _channel;

  /// Requests Android `ScreenSecurityGuard.setFlagSecure(window, enabled)`.
  Future<void> setFlagSecure(bool enabled) async {
    try {
      await _channel.invokeMethod<Object?>(setFlagSecureMethodName, enabled);
    } on MissingPluginException {
      // Non-Android / headless test host without Android WindowMethodChannel.
    } on PlatformException {
      // Fail-closed: MainActivity.onCreate already enforces FLAG_SECURE natively.
    }
  }

  /// Queries whether `FLAG_SECURE` is currently enabled on Android `Window`.
  Future<bool> isFlagSecureEnabled() async {
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        isFlagSecureEnabledMethodName,
      );
      return raw == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Copies sensitive secret text to the Android clipboard marked as sensitive
  /// (`EXTRA_IS_SENSITIVE`) with timed auto-clear after [autoClearSeconds].
  ///
  /// Falls back cleanly to Flutter [Clipboard.setData] on non-Android/test hosts
  /// where `ScreenSecurityGuard` is absent.
  Future<bool> copySensitiveToClipboard(
    String text, {
    int autoClearSeconds = 60,
  }) async {
    if (text.isEmpty) {
      return false;
    }
    final int effectiveSeconds =
        autoClearSeconds <= 0 ? 60 : autoClearSeconds.clamp(1, 300);
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        copySensitiveToClipboardMethodName,
        <String, Object>{
          'text': text,
          'autoClearSeconds': effectiveSeconds,
        },
      );
      if (raw is bool) {
        return raw;
      }
      return true;
    } on MissingPluginException {
      try {
        await Clipboard.setData(ClipboardData(text: text));
        return true;
      } on Object {
        return false;
      }
    } on PlatformException {
      return false;
    } on Object {
      return false;
    }
  }
}

/// Raw Tier-1 return payload from Android `QrScannerBridge` (`org.kijiji.community/qr_scanner`,
/// `ADR-0002` Sprint J Addendum, `SEC-SJ-02`).
class QrScannerChannelResponse {
  QrScannerChannelResponse({
    this.text,
    this.secretBytes,
    this.errorCode,
    this.cancelled = false,
  });

  final String? text;
  final Uint8List? secretBytes;
  final String? errorCode;
  final bool cancelled;

  void wipeSecretBytes() {
    safeZeroizeBytes(secretBytes);
  }

  @override
  String toString() =>
      'QrScannerChannelResponse(cancelled: $cancelled, '
      'hasText: ${text != null && text!.isNotEmpty}, '
      'hasSecretBytes: ${secretBytes != null && secretBytes!.isNotEmpty}, '
      'errorCode: $errorCode)';
}

/// Tier-1 client for Android pure-FOSS CameraX + ZXing QR Scanner channel
/// (`org.kijiji.community/qr_scanner`, `SEC-SJ-02`).
class QrScannerChannel {
  const QrScannerChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'org.kijiji.community/qr_scanner';
  static const String scanQrMethodName = 'scanQr';

  final MethodChannel _channel;

  Future<QrScannerChannelResponse> scanQr({required String mode}) async {
    Uint8List? rawBytes;
    Uint8List? ownedBytes;
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        scanQrMethodName,
        <String, Object>{'mode': mode},
      );
      if (raw == null) {
        return QrScannerChannelResponse(cancelled: true);
      }
      if (raw is Uint8List) {
        rawBytes = raw;
        if (raw.isEmpty) {
          return QrScannerChannelResponse(cancelled: true);
        }
        ownedBytes = Uint8List(raw.length)..setAll(0, raw);
        final Uint8List transferred = ownedBytes;
        ownedBytes = null;
        return QrScannerChannelResponse(secretBytes: transferred);
      }
      if (raw is String) {
        final String trimmed = raw.trim();
        if (trimmed.isEmpty) {
          return QrScannerChannelResponse(cancelled: true);
        }
        return QrScannerChannelResponse(text: trimmed);
      }
      if (raw is Map<Object?, Object?>) {
        final Object? mapCancelled = raw['cancelled'];
        if (mapCancelled == true) {
          return QrScannerChannelResponse(cancelled: true);
        }
        final Object? mapBytes = raw['bytes'] ?? raw['payloadBytes'];
        if (mapBytes is Uint8List) {
          rawBytes = mapBytes;
          if (mapBytes.isEmpty) {
            return QrScannerChannelResponse(cancelled: true);
          }
          ownedBytes = Uint8List(mapBytes.length)..setAll(0, mapBytes);
          final Uint8List transferred = ownedBytes;
          ownedBytes = null;
          return QrScannerChannelResponse(secretBytes: transferred);
        }
        final Object? mapPayload = raw['payload'] ?? raw['text'];
        if (mapPayload is String && mapPayload.trim().isNotEmpty) {
          return QrScannerChannelResponse(text: mapPayload.trim());
        }
        final Object? mapError = raw['errorCode'];
        if (mapError is String && mapError.trim().isNotEmpty) {
          return QrScannerChannelResponse(errorCode: mapError.trim());
        }
      }
      return QrScannerChannelResponse(errorCode: 'QR_PAYLOAD_REJECTED');
    } on MissingPluginException {
      return QrScannerChannelResponse(errorCode: 'CAMERA_UNAVAILABLE');
    } on PlatformException catch (e) {
      final String code = e.code.trim().toUpperCase();
      if (code == 'QR_SCAN_CANCELLED' || code == 'CANCELLED') {
        return QrScannerChannelResponse(cancelled: true);
      }
      if (code == 'CAMERA_PERMISSION_DENIED' ||
          code == 'CAMERA_UNAVAILABLE' ||
          code == 'QR_PAYLOAD_REJECTED' ||
          code == 'QR_KEY_IN_WRONG_MODE') {
        return QrScannerChannelResponse(errorCode: code);
      }
      return QrScannerChannelResponse(errorCode: 'CAMERA_UNAVAILABLE');
    } on Object {
      return QrScannerChannelResponse(errorCode: 'CAMERA_UNAVAILABLE');
    } finally {
      safeZeroizeBytes(rawBytes);
      safeZeroizeBytes(ownedBytes);
    }
  }
}

/// Raw Tier-1 biometric unlock payload returning an owned mutable [Uint8List]
/// (`ADR-0002` Sprint J Addendum, `SEC-SJ-01` — zero immutable Dart `String` PIN payloads!).
class BiometricUnlockChannelPayload {
  BiometricUnlockChannelPayload({
    this.pinBytes,
    this.errorCode,
    this.cancelled = false,
  });

  final Uint8List? pinBytes;
  final String? errorCode;
  final bool cancelled;

  bool get success => pinBytes != null && pinBytes!.isNotEmpty && errorCode == null;

  void wipePinBytes() {
    safeZeroizeBytes(pinBytes);
  }

  @override
  String toString() =>
      'BiometricUnlockChannelPayload(success: $success, cancelled: $cancelled, '
      'errorCode: $errorCode, pinBytes: <REDACTED_PIN>)';
}

/// Tier-1 client for Android hardware-backed `BIOMETRIC_STRONG` Spend-PIN channel
/// (`org.kijiji.community/biometric_auth`, `SEC-SJ-01`).
class BiometricAuthChannel {
  const BiometricAuthChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'org.kijiji.community/biometric_auth';
  static const String isBiometricAvailableMethodName = 'isBiometricAvailable';
  static const String hasEnrolledBiometricPinMethodName =
      'hasEnrolledBiometricPin';
  static const String enrollBiometricPinMethodName = 'enrollBiometricPin';
  static const String unlockBiometricPinMethodName = 'unlockBiometricPin';
  static const String wipeBiometricPinMethodName = 'wipeBiometricPin';

  final MethodChannel _channel;

  Future<bool> isBiometricAvailable() async {
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        isBiometricAvailableMethodName,
      );
      return raw == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    } on Object {
      return false;
    }
  }

  Future<bool> hasEnrolledBiometricPin({required String slot}) async {
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        hasEnrolledBiometricPinMethodName,
        <String, Object>{'slot': slot},
      );
      return raw == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    } on Object {
      return false;
    }
  }

  /// Enrolls [pinBytes] into Android hardware-backed `BIOMETRIC_STRONG` `CryptoObject`.
  /// Copies [pinBytes] transiently for dispatch and wipes the local copy in `finally`.
  Future<({bool success, String? errorCode})> enrollBiometricPin({
    required String slot,
    required Uint8List pinBytes,
  }) async {
    if (pinBytes.isEmpty) {
      return (success: false, errorCode: 'PIN_FORMAT_INVALID');
    }
    final Uint8List transientCopy = Uint8List.fromList(pinBytes);
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        enrollBiometricPinMethodName,
        <String, Object>{
          'slot': slot,
          'pinBytes': transientCopy,
        },
      );
      if (raw == true) {
        return (success: true, errorCode: null);
      }
      return (success: false, errorCode: 'BIOMETRIC_UNAVAILABLE');
    } on MissingPluginException {
      return (success: false, errorCode: 'BIOMETRIC_UNAVAILABLE');
    } on PlatformException catch (e) {
      final String code = e.code.trim().toUpperCase();
      if (code == 'BIOMETRIC_CANCELED' ||
          code == 'BIOMETRIC_CANCELLED' ||
          code == 'USER_CANCELED' ||
          code == 'USER_CANCELLED') {
        return (success: false, errorCode: 'BIOMETRIC_CANCELED');
      }
      return (
        success: false,
        errorCode: code.isEmpty ? 'BIOMETRIC_UNAVAILABLE' : code,
      );
    } on Object {
      return (success: false, errorCode: 'BIOMETRIC_UNAVAILABLE');
    } finally {
      safeZeroizeBytes(transientCopy);
    }
  }

  /// Authenticates with `BIOMETRIC_STRONG` and unwraps the slot Spend PIN strictly
  /// into an owned mutable [Uint8List] buffer (caller MUST wipe in `finally`).
  Future<BiometricUnlockChannelPayload> unlockBiometricPin({
    required String slot,
  }) async {
    Uint8List? rawBytes;
    Uint8List? ownedBytes;
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        unlockBiometricPinMethodName,
        <String, Object>{'slot': slot},
      );
      if (raw == null) {
        return BiometricUnlockChannelPayload(cancelled: true);
      }
      if (raw is Uint8List) {
        rawBytes = raw;
        if (raw.isEmpty) {
          return BiometricUnlockChannelPayload(errorCode: 'BIOMETRIC_UNAVAILABLE');
        }
        ownedBytes = Uint8List(raw.length)..setAll(0, raw);
        final Uint8List transferred = ownedBytes;
        ownedBytes = null;
        return BiometricUnlockChannelPayload(pinBytes: transferred);
      }
      if (raw is Map<Object?, Object?>) {
        final Object? mapBytes = raw['pinBytes'];
        if (mapBytes is Uint8List && mapBytes.isNotEmpty) {
          rawBytes = mapBytes;
          ownedBytes = Uint8List(mapBytes.length)..setAll(0, mapBytes);
          final Uint8List transferred = ownedBytes;
          ownedBytes = null;
          return BiometricUnlockChannelPayload(pinBytes: transferred);
        }
      }
      return BiometricUnlockChannelPayload(errorCode: 'BIOMETRIC_UNAVAILABLE');
    } on MissingPluginException {
      return BiometricUnlockChannelPayload(errorCode: 'BIOMETRIC_UNAVAILABLE');
    } on PlatformException catch (e) {
      final String code = e.code.trim().toUpperCase();
      if (code == 'BIOMETRIC_CANCELED' ||
          code == 'BIOMETRIC_CANCELLED' ||
          code == 'USER_CANCELED' ||
          code == 'USER_CANCELLED') {
        return BiometricUnlockChannelPayload(cancelled: true);
      }
      if (code == 'BIOMETRIC_INVALIDATED' ||
          code == 'KEY_PERMANENTLY_INVALIDATED') {
        return BiometricUnlockChannelPayload(errorCode: 'BIOMETRIC_INVALIDATED');
      }
      return BiometricUnlockChannelPayload(
        errorCode: code.isEmpty ? 'BIOMETRIC_UNAVAILABLE' : code,
      );
    } on Object {
      return BiometricUnlockChannelPayload(errorCode: 'BIOMETRIC_UNAVAILABLE');
    } finally {
      safeZeroizeBytes(rawBytes);
      safeZeroizeBytes(ownedBytes);
    }
  }

  Future<bool> wipeBiometricPin({required String slot}) async {
    try {
      final Object? raw = await _channel.invokeMethod<Object?>(
        wipeBiometricPinMethodName,
        <String, Object>{'slot': slot},
      );
      return raw == true;
    } on MissingPluginException {
      return true;
    } on PlatformException {
      return false;
    } on Object {
      return false;
    }
  }
}

/// Tier-1 client for Android App Deep-Link Bridge (`org.kijiji.community/app_deeplink`,
/// `ADR-0002` Sprint J Addendum, `SEC-SJ-03`).
class AppDeepLinkChannel {
  const AppDeepLinkChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'org.kijiji.community/app_deeplink';
  static const String consumePendingUriMethodName = 'consumePendingUri';
  static const String clearPendingUriMethodName = 'clearPendingUri';
  static const String onAppDeepLinkUriEventName = 'onAppDeepLinkUri';

  final MethodChannel _channel;

  void setMethodCallHandler(Future<dynamic> Function(MethodCall call)? handler) {
    _channel.setMethodCallHandler(handler);
  }

  Future<String?> consumePendingUri() async {
    try {
      return await _channel.invokeMethod<String>(consumePendingUriMethodName);
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    } on Object {
      return null;
    }
  }

  Future<void> clearPendingUri() async {
    try {
      await _channel.invokeMethod<void>(clearPendingUriMethodName);
    } on MissingPluginException {
      // Non-Android / headless test host.
    } on PlatformException {
      // Ignore cleanup failure cleanly.
    } on Object {
      // Ignore cleanup failure cleanly.
    }
  }
}
