/// Tier-1 Native Security Platform Channel Clients (`ARCH-M2S1-001` §2, §4).
///
/// Strictly confined inside Tier-1 `lib/core/security/**` so Tier-3
/// `lib/presentation/**` retains ZERO direct platform-channel or Tier-1 security
/// imports (`DAG-03`). Consumed strictly by Tier-2 `lib/application/**`.

import 'dart:typed_data';

import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;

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
    masterStorageKeyBytes.fillRange(0, masterStorageKeyBytes.length, 0);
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

  /// Validates and parses the decoded platform-channel bootstrap map fail-closed,
  /// wiping any received `masterStorageKeyBytes` buffer in-place on rejection.
  static KeystoreBootstrapPayload parseBootstrapPayload(Object? raw) {
    Uint8List? keyBytes;
    try {
      if (raw is! Map<Object?, Object?>) {
        throw StateError('KEYSTORE_UNAVAILABLE');
      }

      final Object? rawRoot = raw['storageRootDir'];
      final Object? rawDb = raw['dbPath'];
      final Object? rawKey = raw['masterStorageKeyBytes'];
      final Object? rawStrongBox = raw['strongBoxBacked'];

      if (rawKey is Uint8List) {
        keyBytes = rawKey;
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

      // Transfer ownership of the mutable key buffer to caller without extra copies.
      final Uint8List ownedKey = rawKey;
      keyBytes = null;
      return KeystoreBootstrapPayload(
        storageRootDir: storageRootDir,
        dbPath: dbPath,
        masterStorageKeyBytes: ownedKey,
        strongBoxBacked: rawStrongBox == true,
      );
    } on StateError {
      if (keyBytes != null) {
        keyBytes.fillRange(0, keyBytes.length, 0);
      }
      rethrow;
    } on Object {
      if (keyBytes != null) {
        keyBytes.fillRange(0, keyBytes.length, 0);
      }
      throw StateError('KEYSTORE_UNAVAILABLE');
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
}
