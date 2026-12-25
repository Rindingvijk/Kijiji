/// Tier-2 Zero-Permission Admin Dashboard QR Deep-Link Bridge
/// (`org.kijiji.community/admin_login_deeplink`, `ADR-0006` §12).
///
/// Receives `kijiji-admin-login://v1?relay=...&challenge=...&code=...` intents
/// from Samsung/Android's native system camera without requesting ANY Android
/// camera or GPS permissions (`AndroidManifest.xml` stays strictly `INTERNET`-only).
///
/// Strictly Tier-2: zero `dart:ffi`, zero `dart:io`, zero third-party packages.

import 'dart:async';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/services.dart'
    show MethodCall, MethodChannel, MissingPluginException, PlatformException;

class AdminLoginDeepLinkBridge {
  AdminLoginDeepLinkBridge({MethodChannel? channelOverride})
      : _channel = channelOverride ??
            const MethodChannel('org.kijiji.community/admin_login_deeplink');

  static final AdminLoginDeepLinkBridge shared = AdminLoginDeepLinkBridge();

  static const int maxUriLength = 512;
  static const String _requiredPrefix = 'kijiji-admin-login://v1?';

  static final RegExp _forbiddenChars = RegExp(
    r'''[\s\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\u061C\uFEFF<>\\"'#]''',
  );

  /// Optional test hook for cold-start `consumePendingUri()` deterministic tests.
  @visibleForTesting
  static String? testPendingUriOverride;

  final MethodChannel _channel;
  final StreamController<String> _uriController =
      StreamController<String>.broadcast();
  bool _listening = false;

  /// Broadcast stream of validated incoming `kijiji-admin-login://v1?...` URIs.
  Stream<String> get uriStream => _uriController.stream;

  /// Fail-closed validator enforcing exact `kijiji-admin-login://v1?` prefix,
  /// `<= 512` chars, zero control/BiDi/quote/angle-bracket/fragment chars, and
  /// zero `poll_secret` smuggling (`ADR-0006` §12.1).
  static String? sanitizeAdminLoginUri(String? raw) {
    if (raw == null) return null;
    final String trimmed = raw.trim();
    if (trimmed.length <= _requiredPrefix.length ||
        trimmed.length > maxUriLength) {
      return null;
    }
    if (!trimmed.toLowerCase().startsWith(_requiredPrefix)) {
      return null;
    }
    if (trimmed.toLowerCase().contains('poll_secret')) {
      return null;
    }
    if (_forbiddenChars.hasMatch(trimmed)) {
      return null;
    }
    return trimmed;
  }

  /// Registers the native `MethodChannel` handler for live `onAdminLoginUri` events.
  void startListening() {
    if (_listening) return;
    _listening = true;
    _channel.setMethodCallHandler(_handleNativeCall);
  }

  /// Unregisters the native `MethodChannel` handler.
  void stopListening() {
    if (!_listening) return;
    _listening = false;
    _channel.setMethodCallHandler(null);
  }

  /// Atomically consumes any buffered cold-start `kijiji-admin-login://v1?...` URI.
  Future<String?> consumePendingUri() async {
    final String? override = testPendingUriOverride;
    if (override != null) {
      testPendingUriOverride = null;
      return sanitizeAdminLoginUri(override);
    }
    try {
      final String? raw = await _channel.invokeMethod<String>(
        'consumePendingUri',
      );
      return sanitizeAdminLoginUri(raw);
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    } catch (_) {
      return null;
    }
  }

  Future<void> _handleNativeCall(MethodCall call) async {
    if (call.method == 'onAdminLoginUri') {
      final String? sanitized = sanitizeAdminLoginUri(
        call.arguments is String ? call.arguments as String : null,
      );
      if (sanitized != null && !_uriController.isClosed) {
        _uriController.add(sanitized);
      }
    }
  }

  /// Deterministic offline test seam to push a deep-link URI as if received from Android `onNewIntent`.
  @visibleForTesting
  void emitUriForTest(String rawUri) {
    final String? sanitized = sanitizeAdminLoginUri(rawUri);
    if (sanitized != null && !_uriController.isClosed) {
      _uriController.add(sanitized);
    }
  }
}
