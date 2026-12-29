/// Tier-2 Hardened App Deep-Link Bridge (`org.kijiji.community/app_deeplink`,
/// `ADR-0002` Sprint J Addendum, `ADR-0006` §19.1 #4, `SEC-SJ-03`).
///
/// Handles `nostr+community://<valid-public-fqdn>?invite=inv_<32-hex>`,
/// `lightning:...`, and `bitcoin:...` intents cleanly while keeping
/// `kijiji-admin-login://v1` exclusively on [AdminLoginDeepLinkBridge].
///
/// Security invariants (`SEC-SJ-03`):
/// - Strict per-scheme validation (zero IP literals, `localhost`/`.local`/`.internal`,
///   userinfo `@`, ports, extra query params, fragments, `nsec1`/`ncryptsec1`/`poll_secret`).
/// - Discards/holds inert `lightning:` & `bitcoin:` URIs when session is locked or
///   device is unprovisioned.
/// - Clears pending URIs unconditionally on `LockAndWipeSession` & `dispose()`.
/// - NEVER auto-joins or auto-pays without explicit user confirmation!

import 'dart:async';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/services.dart' show MethodCall;

import '../core/security/native_security_channels.dart'
    show AppDeepLinkChannel;
import 'qr_scanner_bridge.dart';

enum AppDeepLinkKind {
  communityInvite,
  lightningPayment,
  bitcoinPayment,
}

/// Validated, fail-closed deep-link intent payload.
class ParsedAppDeepLink {
  const ParsedAppDeepLink({
    required this.kind,
    required this.rawUri,
    this.relayHost,
    this.canonicalRelayWssUrl,
    this.inviteCode,
    this.paymentTarget,
  });

  final AppDeepLinkKind kind;
  final String rawUri;
  final String? relayHost;
  final String? canonicalRelayWssUrl;
  final String? inviteCode;
  final String? paymentTarget;

  bool get isPayment =>
      kind == AppDeepLinkKind.lightningPayment ||
      kind == AppDeepLinkKind.bitcoinPayment;

  bool get isCommunityInvite => kind == AppDeepLinkKind.communityInvite;
}

class AppDeepLinkBridge {
  AppDeepLinkBridge({AppDeepLinkChannel? channelOverride})
      : _channel = channelOverride ?? const AppDeepLinkChannel();

  static final AppDeepLinkBridge shared = AppDeepLinkBridge();

  static const int maxUriLength = 2048;

  @visibleForTesting
  static String? testPendingUriOverride;

  final AppDeepLinkChannel _channel;
  final StreamController<ParsedAppDeepLink> _uriController =
      StreamController<ParsedAppDeepLink>.broadcast();
  bool _listening = false;
  bool _isSessionUnlocked = false;
  bool _isDeviceProvisioned = false;

  /// Broadcast stream of validated incoming deep links permitted under current session state.
  Stream<ParsedAppDeepLink> get uriStream => _uriController.stream;

  /// Updates session-lock & provisioning gates (`SEC-SJ-03`, `LOW-SJ-W1-02`).
  ///
  /// Does NOT clear buffered cold-start `nostr+community://` invite URIs so
  /// unprovisioned cold-start onboarding can consume them safely while
  /// [filterBySessionGuard] unconditionally drops `lightning:` / `bitcoin:`
  /// payment URIs whenever locked or unprovisioned. Explicit `clearPendingUri()`
  /// is reserved for `LockAndWipeSession`, device reset, and `dispose()`.
  void updateSessionGuard({
    required bool isSessionUnlocked,
    required bool isDeviceProvisioned,
  }) {
    _isSessionUnlocked = isSessionUnlocked;
    _isDeviceProvisioned = isDeviceProvisioned;
  }

  /// Fail-closed per-scheme URI validator (`SEC-SJ-03`).
  static ParsedAppDeepLink? parseAndValidateUri(String? raw) {
    if (raw == null) return null;
    final String trimmed = raw.trim();
    if (trimmed.isEmpty || trimmed.length > maxUriLength) {
      return null;
    }

    // Strict printable ASCII `0x21..=0x7E`, zero control/BiDi/HTML/backslash/fragment.
    for (int i = 0; i < trimmed.length; i++) {
      final int c = trimmed.codeUnitAt(i);
      if (c < 0x21 ||
          c > 0x7E ||
          c == 0x3C || // `<`
          c == 0x3E || // `>`
          c == 0x5C || // `\`
          c == 0x23) {
        // `#`
        return null;
      }
    }

    final String lower = trimmed.toLowerCase();
    if (lower.contains('nsec1') ||
        lower.contains('ncryptsec1') ||
        lower.contains('poll_secret')) {
      return null;
    }

    if (lower.startsWith('nostr+community://')) {
      final String? validated =
          QrScannerBridge.sanitizeCommunityJoinQrUri(trimmed);
      if (validated == null) return null;
      final String afterScheme =
          validated.substring('nostr+community://'.length);
      final int qIdx = afterScheme.indexOf('?invite=');
      if (qIdx <= 0) return null;
      final String host = afterScheme.substring(0, qIdx);
      final String invite = afterScheme.substring(qIdx + '?invite='.length);
      return ParsedAppDeepLink(
        kind: AppDeepLinkKind.communityInvite,
        rawUri: validated,
        relayHost: host,
        canonicalRelayWssUrl: 'wss://$host',
        inviteCode: invite,
      );
    }

    if (lower.startsWith('lightning:')) {
      final String payload = trimmed.substring('lightning:'.length);
      if (payload.length < 4) return null;
      return ParsedAppDeepLink(
        kind: AppDeepLinkKind.lightningPayment,
        rawUri: trimmed,
        paymentTarget: payload,
      );
    }

    if (lower.startsWith('bitcoin:')) {
      final String payload = trimmed.substring('bitcoin:'.length);
      if (payload.length < 14) return null;
      return ParsedAppDeepLink(
        kind: AppDeepLinkKind.bitcoinPayment,
        rawUri: trimmed,
        paymentTarget: trimmed,
      );
    }

    return null;
  }

  /// Evaluates session-lock & provisioning guards (`SEC-SJ-03`):
  /// - `lightning:` and `bitcoin:` are strictly discarded unless the device is
  ///   provisioned AND the session is unlocked.
  /// - `nostr+community://` invites are permitted on both Onboarding and active
  ///   unlocked shell (always requiring explicit user confirmation!).
  static ParsedAppDeepLink? filterBySessionGuard(
    ParsedAppDeepLink? parsed, {
    required bool isSessionUnlocked,
    required bool isDeviceProvisioned,
  }) {
    if (parsed == null) return null;
    if (parsed.isPayment && (!isSessionUnlocked || !isDeviceProvisioned)) {
      return null;
    }
    return parsed;
  }

  void startListening() {
    if (_listening) return;
    _listening = true;
    _channel.setMethodCallHandler(_handleNativeCall);
  }

  void stopListening() {
    if (!_listening) return;
    _listening = false;
    _channel.setMethodCallHandler(null);
  }

  /// Atomically consumes any buffered cold-start URI, applying [filterBySessionGuard].
  Future<ParsedAppDeepLink?> consumePendingUri({
    required bool isSessionUnlocked,
    required bool isDeviceProvisioned,
  }) async {
    _isSessionUnlocked = isSessionUnlocked;
    _isDeviceProvisioned = isDeviceProvisioned;

    final String? override = testPendingUriOverride;
    if (override != null) {
      testPendingUriOverride = null;
      return filterBySessionGuard(
        parseAndValidateUri(override),
        isSessionUnlocked: isSessionUnlocked,
        isDeviceProvisioned: isDeviceProvisioned,
      );
    }

    final String? raw = await _channel.consumePendingUri();
    return filterBySessionGuard(
      parseAndValidateUri(raw),
      isSessionUnlocked: isSessionUnlocked,
      isDeviceProvisioned: isDeviceProvisioned,
    );
  }

  /// Unconditionally clears any buffered pending URI (`LockAndWipeSession` & `dispose()`).
  Future<void> clearPendingUri() async {
    testPendingUriOverride = null;
    await _channel.clearPendingUri();
  }

  Future<void> _handleNativeCall(MethodCall call) async {
    if (call.method == AppDeepLinkChannel.onAppDeepLinkUriEventName) {
      final String? raw = call.arguments is String ? call.arguments as String : null;
      final ParsedAppDeepLink? allowed = filterBySessionGuard(
        parseAndValidateUri(raw),
        isSessionUnlocked: _isSessionUnlocked,
        isDeviceProvisioned: _isDeviceProvisioned,
      );
      if (allowed != null && !_uriController.isClosed) {
        _uriController.add(allowed);
      }
    }
  }

  /// Deterministic test seam simulating an inbound Android `onNewIntent` deep link.
  @visibleForTesting
  ParsedAppDeepLink? emitUriForTest(
    String rawUri, {
    bool? isSessionUnlockedOverride,
    bool? isDeviceProvisionedOverride,
  }) {
    final ParsedAppDeepLink? allowed = filterBySessionGuard(
      parseAndValidateUri(rawUri),
      isSessionUnlocked: isSessionUnlockedOverride ?? _isSessionUnlocked,
      isDeviceProvisioned: isDeviceProvisionedOverride ?? _isDeviceProvisioned,
    );
    if (allowed != null && !_uriController.isClosed) {
      _uriController.add(allowed);
    }
    return allowed;
  }
}
